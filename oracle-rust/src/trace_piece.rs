//! The positional replay plan for a Kev-4B stage-2 trace opening.
use super::recurrent::PositionCapture;
use borsh::{BorshDeserialize, BorshSerialize};
use keryx_consensus_core::config::params::{trace_rules, Lineup, H18_ACTIVATION_DAA};
use keryx_verifiable_inference::{
    chain::{self, ChainCtx, Resid},
    draw,
    manifest::{self, Chain, Entry},
    merkle::{b3_chunks_proof, b3_path, b3_root, rt_range_proof, B3_CHUNK},
    opening::{
        ChainPart, ChunkRange, EntryOpening, LeafBytes, LeafChunk, LinkOpening, Opening,
        Point as OpeningPoint, PrefixPoint, MAX_BODY_LEN,
    },
    prefix, seq,
    verify::{self, ResponseCtx, TierCtx},
};
use std::{
    io::{Read, Write},
    path::Path,
};

#[derive(BorshDeserialize, BorshSerialize)]
struct Duty {
    accepted_daa: u64,
    response_id: [u8; 32],
    request_hash: [u8; 32],
    seed: [u8; 32],
    trace_root: [u8; 32],
    positions: u32,
}

#[derive(BorshDeserialize, BorshSerialize)]
struct Point {
    rank: u32,
    gate: u32,
    position: u32,
    row: u64,
    slot: u32,
    source: Option<u32>,
    head_gate: Option<u32>,
}

#[derive(BorshDeserialize, BorshSerialize)]
struct Plan {
    points: Vec<Point>,
    prefix_position: u32,
    prefix_token: u32,
    captures: Vec<(u32, u32)>,
}

fn points(
    duty: &Duty,
    ctx: &ChainCtx,
    prefix_ctx: &prefix::PrefixCtx,
    products: u64,
    entry: impl Fn(u64) -> Option<Entry>,
) -> Option<Plan> {
    let n = u64::from(duty.positions);
    let mut points = Vec::new();
    let mut captures = Vec::new();
    let mut capture = |position, leaf| {
        if !captures.contains(&(position, leaf)) {
            captures.push((position, leaf));
        }
    };
    for i in 0..draw::POINTS {
        let random = draw::point(&duty.seed, i);
        let rank = random[1].checked_rem(products)?;
        let declared = entry(rank)?;
        let position = if declared.role == manifest::ROLE_OUTPUT {
            duty.positions.checked_sub(1)?
        } else {
            (random[0] % n) as u32
        };
        let gate = if declared.glu_form == manifest::FORM_PAIR_UP {
            u64::from(declared.partner)
        } else {
            rank
        };
        let product = entry(gate)?;
        let heads = declared.role == manifest::ROLE_HEADS;
        if product.n_exp > 1 && !heads {
            return None;
        }
        let slots = if heads { u64::from(product.n_exp) } else { 1 };
        let outputs = if product.glu_form == manifest::FORM_SPLIT {
            product.m / 2
        } else {
            product.m
        };
        let row = random[2].checked_rem(outputs)?;
        let slot = (random[3] >> 32).checked_rem(slots)? as u32;
        let Chain::Product(link) = product.chain else {
            return None;
        };
        let layer = u64::from(link.layer);
        let source = match link.link {
            manifest::LINK_NONE => None,
            manifest::LINK_ATTN_IN => layer
                .checked_sub(1)
                .map(|p| chain::resid_leaf(products, p, Resid::Out) as u32),
            manifest::LINK_FFN_IN => Some(chain::resid_leaf(products, layer, Resid::Attn) as u32),
            manifest::LINK_HEAD => Some(chain::resid_leaf(
                products,
                u64::from(ctx.n_layers.checked_sub(1)?),
                Resid::Out,
            ) as u32),
            manifest::LINK_GLU
            | manifest::LINK_DIRECT
            | manifest::LINK_HEAD_SLICE
            | manifest::LINK_NORMED
            | manifest::LINK_HEAD_GATED => Some(2 * link.src + 1),
            _ => return None,
        };
        let head_gate = (link.link == manifest::LINK_HEAD_GATED).then(|| 2 * link.norm + 1);
        capture(position, 2 * gate as u32);
        capture(position, 2 * gate as u32 + 1);
        for leaf in source.into_iter().chain(head_gate) {
            capture(position, leaf);
        }
        points.push(Point {
            rank: rank as u32,
            gate: gate as u32,
            position,
            row,
            slot,
            source,
            head_gate,
        });
    }
    let position = prefix::position(&duty.seed, prefix_ctx.offset);
    if position >= n {
        return None;
    }
    let prefix_token = prefix::expected_token(prefix_ctx, &duty.request_hash, position)?;
    capture(position as u32, 0);
    Some(Plan {
        points,
        prefix_position: position as u32,
        prefix_token,
        captures,
    })
}

type Hash = [u8; 32];

#[derive(BorshDeserialize, BorshSerialize)]
struct Position {
    token: u32,
    ubatch: u32,
}

#[derive(BorshDeserialize)]
struct Witness {
    duty: Duty,
    position_roots: Vec<Hash>,
    sequence_root: Hash,
    positions: Vec<Position>,
    captures: Vec<PositionCapture>,
    weights: Vec<(u64, Vec<u8>, Vec<Hash>)>,
}

fn assemble(
    plan: Plan,
    witness: Witness,
    tier: &TierCtx,
    ctx: &ChainCtx,
    prefix_ctx: &prefix::PrefixCtx,
    entry: impl Fn(u64) -> Option<Entry>,
    entry_open: impl Fn(u64) -> Option<EntryOpening>,
    build: bool,
    mut output: impl Write,
) -> Result<(), &'static str> {
    let n = witness.duty.positions as usize;
    if witness.position_roots.len() != n
        || witness.positions.len() != n
        || witness.captures.len() != plan.captures.len()
    {
        return Err("invalid stage-2 trace witness geometry");
    }
    let pos_root = b3_root(&witness.position_roots);
    if seq::trace_root(&pos_root, &witness.sequence_root) != witness.duty.trace_root {
        return Err("stage-2 trace differs from committed roots");
    }
    for (&(position, leaf), capture) in plan.captures.iter().zip(&witness.captures) {
        if capture.leaves.len() != 563
            || witness.position_roots.get(position as usize) != Some(&b3_root(&capture.leaves))
            || capture.leaves.get(leaf as usize) != Some(blake3::hash(&capture.bytes).as_bytes())
        {
            return Err("stage-2 replay differs from committed leaf");
        }
    }
    let capture = |position, leaf| {
        plan.captures
            .iter()
            .position(|&point| point == (position, leaf))
            .and_then(|i| witness.captures.get(i))
    };
    let chunk = |position, leaf, index: u64| -> Option<LeafChunk> {
        let c = capture(position, leaf)?;
        let start = usize::try_from(index).ok()?.checked_mul(B3_CHUNK)?;
        let part = c.bytes.get(start..c.bytes.len().min(start + B3_CHUNK))?;
        if part.is_empty() {
            return None;
        }
        Some(LeafChunk {
            index: u32::try_from(index).ok()?,
            total_len: u32::try_from(c.bytes.len()).ok()?,
            chunk: part.to_vec(),
            chunk_path: b3_chunks_proof(&c.bytes, index, 1),
            leaf_path: b3_path(&c.leaves, leaf as usize),
        })
    };
    let whole = |position, leaf| -> Option<LeafBytes> {
        let c = capture(position, leaf)?;
        Some(LeafBytes {
            bytes: c.bytes.clone(),
            leaf_path: b3_path(&c.leaves, leaf as usize),
        })
    };

    let mut ranges = Vec::new();
    let mut supplied_weights = witness.weights.into_iter();
    let mut range = |first, last| {
        if first > last || last >= tier.n_chunks {
            return None;
        }
        if !build {
            ranges.push((first, last));
            return Some(ChunkRange::default());
        }
        let (provided, chunks, proof) = supplied_weights.next()?;
        if provided != first || chunks.len() as u64 != (last - first + 1) * 32 || proof.len() > 64 {
            return None;
        }
        Some(ChunkRange {
            first_chunk: first,
            chunks,
            proof,
        })
    };
    let row_range = |rank, slot, row| {
        let (first, last, _) = entry(rank)?.row_chunks(slot, row)?;
        Some((first, last))
    };
    let fragment_range = |rank, offset: u64, len: u64| {
        let base = entry(rank)?.chunk_base;
        Some((
            base + offset / 32,
            base + (offset + len.checked_sub(1)?) / 32,
        ))
    };
    let norm_range = |rank, block| {
        let k = entry(rank)?.k;
        let (base, count) = chain::norm_fragment(block, k);
        fragment_range(
            rank,
            4 * base * 32,
            4 * (count * 32).min(k.checked_sub(base * 32)?),
        )
    };
    let mut weight = |(first, last)| range(first, last);
    let response = ResponseCtx {
        trace_root: pos_root,
        n_prompt: witness.duty.positions,
        n_pos: witness.duty.positions,
    };
    let mut proof = Opening {
        response_txid: witness.duty.response_id,
        roots: Some((pos_root, witness.sequence_root)),
        ..Default::default()
    };
    let mut construct = || -> Option<()> {
        for (index, point) in plan.points.iter().enumerate() {
            let at = point.position;
            let position = witness.positions.get(at as usize)?;
            let product = entry(u64::from(point.gate))?;
            let Chain::Product(link) = product.chain else {
                return None;
            };
            let x = capture(at, 2 * point.gate)?;
            let m = if product.glu_form == manifest::FORM_SPLIT {
                product.m / 2
            } else {
                product.m
            };
            let y = chunk(
                at,
                2 * point.gate + 1,
                (u64::from(point.slot) * m + point.row) * 4 / B3_CHUNK as u64,
            )?;
            let mut rows = vec![weight(row_range(
                u64::from(point.gate),
                u64::from(point.slot),
                point.row,
            )?)?];
            let partner = match product.glu_form {
                manifest::FORM_NONE => None,
                manifest::FORM_SPLIT => {
                    rows.push(weight(row_range(
                        u64::from(point.gate),
                        u64::from(point.slot),
                        point.row + m,
                    )?)?);
                    None
                }
                manifest::FORM_PAIR_GATE => {
                    let up = u64::from(product.partner);
                    rows.push(weight(row_range(up, u64::from(point.slot), point.row)?)?);
                    Some(entry_open(if point.rank == point.gate {
                        up
                    } else {
                        u64::from(point.gate)
                    })?)
                }
                _ => return None,
            };
            let bias = if product.bias == manifest::NONE {
                None
            } else {
                let rank = u64::from(product.bias);
                Some((
                    entry_open(rank)?,
                    weight(fragment_range(rank, point.row * 4, 4)?)?,
                ))
            };
            let opening = OpeningPoint {
                n_ubatch: position.ubatch,
                pos_path: b3_path(&witness.position_roots, at as usize),
                meta_path: b3_path(&x.leaves, x.leaves.len() - 1),
                entry: entry_open(u64::from(point.rank))?,
                partner,
                bias,
                rows,
                x: x.bytes.clone(),
                x_path: b3_path(&x.leaves, 2 * point.gate as usize),
                y_total_len: y.total_len,
                y_chunk_index: y.index,
                y_chunk: y.chunk,
                y_chunk_path: y.chunk_path,
                y_path: y.leaf_path,
            };
            let layout = verify::input_layout(product.role, position.ubatch, product.wtype);
            let one = verify::x_len(product.k, layout) as usize;
            let start = point.slot as usize * one;
            let xs = if opening.x.len() == one {
                &opening.x[..]
            } else {
                opening.x.get(start..start + one)?
            };
            let block =
                || chain::link_block(&witness.duty.seed, index as u32, xs, layout, product.k);
            let norm = |rank, block| Some((entry_open(rank)?, norm_range(rank, block)?));
            let link_proof = match (link.link, point.source) {
                (manifest::LINK_NONE, None) => LinkOpening::None,
                (manifest::LINK_ATTN_IN, None) => {
                    let embd = u64::from(ctx.embd_entry);
                    let (norm_entry, norm_weights) = norm(u64::from(link.norm), block()?)?;
                    LinkOpening::Token {
                        embd: (
                            entry_open(embd)?,
                            weight(row_range(embd, 0, u64::from(position.token))?)?,
                        ),
                        norm: (norm_entry, weight(norm_weights)?),
                    }
                }
                (manifest::LINK_HEAD_SLICE, Some(leaf)) => {
                    let src = entry(u64::from(link.src))?;
                    let width = src.m.checked_div(u64::from(product.n_exp))?;
                    let index =
                        (u64::from(point.slot) * width + block()? * 32) / (B3_CHUNK / 4) as u64;
                    LinkOpening::Source {
                        src: entry_open(u64::from(link.src))?,
                        y: chunk(at, leaf, index)?,
                        ids: None,
                    }
                }
                (manifest::LINK_GLU | manifest::LINK_DIRECT, Some(leaf)) => LinkOpening::Source {
                    src: entry_open(u64::from(link.src))?,
                    y: chunk(at, leaf, block()? / chain::CHUNK_BLOCKS)?,
                    ids: None,
                },
                (manifest::LINK_HEAD_GATED, Some(leaf)) => LinkOpening::Gated {
                    src: entry_open(u64::from(link.src))?,
                    y: chunk(at, leaf, block()? / chain::CHUNK_BLOCKS)?,
                    gate: chunk(at, point.head_gate?, 0)?,
                },
                (_, Some(leaf)) => {
                    let (norm_entry, norm_weights) = norm(u64::from(link.norm), block()?)?;
                    LinkOpening::Norm {
                        src: whole(at, leaf)?,
                        norm: (norm_entry, weight(norm_weights)?),
                    }
                }
                _ => return None,
            };
            if build
                && chain::verify_chain_point(
                    tier,
                    ctx,
                    &response,
                    &witness.duty.seed,
                    index as u32,
                    &opening,
                    position.token,
                    &link_proof,
                    None,
                )
                .is_err()
            {
                return None;
            }
            proof.points.push(opening);
            proof.links.push((position.token, link_proof));
            proof.experts.push(None);
        }
        let at = plan.prefix_position;
        let position = witness.positions.get(at as usize)?;
        if position.token != plan.prefix_token {
            return None;
        }
        let x = capture(at, 0)?;
        let product = entry(0)?;
        let layout = verify::input_layout(product.role, position.ubatch, product.wtype);
        let block = chain::link_block(
            &witness.duty.seed,
            prefix::PREFIX_POINT,
            &x.bytes,
            layout,
            product.k,
        )?;
        let embd = u64::from(prefix_ctx.embd_entry);
        let embd = (
            entry_open(embd)?,
            weight(row_range(embd, 0, u64::from(plan.prefix_token))?)?,
        );
        let norm = if prefix_ctx.norm_entry == manifest::NONE {
            Default::default()
        } else {
            let rank = u64::from(prefix_ctx.norm_entry);
            (entry_open(rank)?, weight(norm_range(rank, block)?)?)
        };
        let pre_norm = if prefix_ctx.pre_norm == manifest::NONE {
            Default::default()
        } else {
            let rank = u64::from(prefix_ctx.pre_norm);
            (
                entry_open(rank)?,
                weight(fragment_range(
                    rank,
                    0,
                    4 * entry(u64::from(prefix_ctx.embd_entry))?.k,
                )?)?,
            )
        };
        let prefix = PrefixPoint {
            n_ubatch: position.ubatch,
            pos_path: b3_path(&witness.position_roots, at as usize),
            meta_path: b3_path(&x.leaves, x.leaves.len() - 1),
            entry: entry_open(0)?,
            x: x.bytes.clone(),
            x_path: b3_path(&x.leaves, 0),
            embd,
            norm,
            pre_norm,
        };
        if build
            && chain::verify_chain_prefix_point(
                tier,
                ctx,
                prefix_ctx,
                &response,
                &witness.duty.seed,
                &witness.duty.request_hash,
                &prefix,
            )
            .is_err()
        {
            return None;
        }
        proof.prefix = Some(prefix);
        Some(())
    };
    construct().ok_or("stage-2 trace witness failed assembly or consensus verification")?;
    if supplied_weights.next().is_some() {
        return Err("trailing stage-2 weight witnesses");
    }
    if !build {
        return output
            .write_all(b"NXTW")
            .and_then(|_| ranges.serialize(&mut output))
            .map_err(|_| "cannot write stage-2 trace weight plan");
    }
    let body = proof.encode();
    let bodies = if body.len() + 33 <= MAX_BODY_LEN {
        vec![body]
    } else {
        ChainPart::split(&proof, MAX_BODY_LEN - 33)
            .ok_or("cannot split stage-2 trace proof")?
            .iter()
            .map(ChainPart::encode)
            .collect()
    };
    output
        .write_all(b"NXTO")
        .and_then(|_| bodies.serialize(&mut output))
        .map_err(|_| "cannot write verified stage-2 trace pieces")
}

pub fn run(
    manifest: &Path,
    mode: &str,
    input: impl Read,
    output: impl Write,
) -> Result<(), &'static str> {
    let cap = if mode == "plan-h18-trace" {
        256
    } else {
        8 << 20
    };
    let mut bytes = Vec::new();
    input
        .take((cap + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read trace duty")?;
    if bytes.len() > cap {
        return Err("stage-2 trace frame exceeds bound");
    }
    run_bytes(
        &super::decision::read_manifest(manifest)?,
        mode,
        &bytes,
        output,
    )
}

pub(crate) fn run_bytes(
    raw: &[u8],
    mode: &str,
    bytes: &[u8],
    mut output: impl Write,
) -> Result<(), &'static str> {
    let (duty, witness) = if mode == "plan-h18-trace" {
        let wire = bytes
            .strip_prefix(b"NXTP")
            .ok_or("invalid trace duty framing")?;
        (
            Duty::try_from_slice(wire).map_err(|_| "invalid trace duty")?,
            None,
        )
    } else {
        let magic = if mode == "build-h18-trace" {
            b"NXTB"
        } else {
            b"NXTF"
        };
        let wire = bytes
            .strip_prefix(magic)
            .ok_or("invalid trace witness framing")?;
        let witness = Witness::try_from_slice(wire).map_err(|_| "invalid trace witness")?;
        let duty = Duty {
            accepted_daa: witness.duty.accepted_daa,
            response_id: witness.duty.response_id,
            request_hash: witness.duty.request_hash,
            seed: witness.duty.seed,
            trace_root: witness.duty.trace_root,
            positions: witness.duty.positions,
        };
        (duty, Some(witness))
    };
    if duty.accepted_daa < H18_ACTIVATION_DAA || !(2..=32768).contains(&duty.positions) {
        return Err("trace duty is outside H18 or has invalid positions");
    }
    let rules =
        trace_rules(0, true, true, true, true, Lineup::H18).ok_or("Tier 0 rules unavailable")?;
    let ctx = rules.chain.as_ref().ok_or("missing chain context")?;
    let prefix_ctx = rules.prefix.as_ref().ok_or("missing prefix context")?;
    let (entries, products) = manifest::read_file(raw).ok_or("invalid trace manifest")?;
    if products as u64 != rules.ctx.n_products || entries.len() as u64 != rules.ctx.n_entries {
        return Err("incorrect trace manifest geometry");
    }
    let roots = entries
        .iter()
        .map(|(_, encoded)| Entry::leaf(encoded))
        .collect::<Vec<_>>();
    if rt_range_proof(&roots, 0, 1).0 != rules.ctx.m_t {
        return Err("incorrect trace manifest root");
    }
    let plan = points(&duty, ctx, prefix_ctx, rules.ctx.n_products, |rank| {
        entries.get(rank as usize).map(|(entry, _)| entry.clone())
    })
    .ok_or("unsupported Kev-4B stage-2 trace draw")?;
    if let Some(witness) = witness {
        return assemble(
            plan,
            witness,
            &rules.ctx,
            ctx,
            prefix_ctx,
            |rank| entries.get(rank as usize).map(|(entry, _)| entry.clone()),
            |rank| {
                let (_, bytes) = entries.get(rank as usize)?;
                Some(EntryOpening {
                    index: u32::try_from(rank).ok()?,
                    bytes: bytes.to_vec(),
                    path: rt_range_proof(&roots, rank, 1).1,
                })
            },
            mode == "build-h18-trace",
            output,
        );
    }
    output
        .write_all(b"NXTC")
        .and_then(|_| plan.serialize(&mut output))
        .map_err(|_| "cannot write stage-2 trace capture plan")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    #[ignore = "requires the official H18 Tier 0 manifest"]
    fn plans_all_kev_products_and_binds_the_prefix_to_the_request() {
        let manifest = std::env::var_os("NEXUS_KEV_MANIFEST").expect("Kev manifest");
        let raw = super::super::decision::read_manifest(Path::new(&manifest)).unwrap();
        let rules = trace_rules(0, true, true, true, true, Lineup::H18).unwrap();
        let ctx = rules.chain.as_ref().unwrap();
        let prefix_ctx = rules.prefix.as_ref().unwrap();
        let (entries, _) = manifest::read_file(&raw).unwrap();
        let entry = |rank: u64| entries.get(rank as usize).map(|(entry, _)| entry.clone());
        let mut products = BTreeSet::new();
        let mut bound = false;
        for nonce in 0u32..4096 {
            let mut duty = Duty {
                accepted_daa: H18_ACTIVATION_DAA,
                positions: 43,
                response_id: [1; 32],
                request_hash: [2; 32],
                trace_root: [3; 32],
                seed: *blake3::hash(&nonce.to_le_bytes()).as_bytes(),
            };
            let plan = points(&duty, ctx, prefix_ctx, rules.ctx.n_products, entry)
                .unwrap_or_else(|| panic!("unsupported draw {nonce}"));
            products.extend(plan.points.iter().map(|p| p.rank));
            assert!(plan
                .captures
                .iter()
                .all(|&(p, l)| p < duty.positions && l < 563));
            duty.request_hash = [7; 32];
            let updated = points(&duty, ctx, prefix_ctx, rules.ctx.n_products, entry).unwrap();
            bound |= updated.prefix_token != plan.prefix_token;
            if bound && products.len() as u64 == rules.ctx.n_products {
                break;
            }
        }
        assert_eq!(products.len() as u64, rules.ctx.n_products);
        assert!(bound);
    }
}
