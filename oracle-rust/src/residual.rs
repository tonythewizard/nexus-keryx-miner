//! Native planner and proof assembler for the dense Kev-4B residual.
use borsh::{BorshDeserialize, BorshSerialize};
use keryx_consensus_core::config::params::{trace_rules, Lineup, H18_ACTIVATION_DAA};
use keryx_verifiable_inference::{
    chain::{self, ChainCtx, Resid},
    draw,
    manifest::{self, Chain, Entry},
    merkle::{b3_chunks_proof, b3_path, b3_root, rt_range_proof, B3_CHUNK},
    opening::{
        ChunkRange, EntryOpening, FeedRow, LeafBytes, LeafChunk, ResidAdd, ResidOpening,
        ResidPoint, ResidSrc, MAX_BODY_LEN,
    },
    seq,
    verify::{ResponseCtx, TierCtx},
};
use std::{
    io::{Read, Write},
    path::Path,
};

type Hash = [u8; 32];

#[derive(Clone, BorshDeserialize, BorshSerialize)]
struct Duty {
    accepted_daa: u64,
    response_id: Hash,
    seed: Hash,
    trace_root: Hash,
    positions: u32,
}

#[derive(BorshDeserialize, BorshSerialize)]
struct Plan {
    position: u32,
    leaves: Vec<u32>,
    weights: Vec<WeightRange>,
}

#[derive(BorshDeserialize, BorshSerialize)]
struct WeightRange {
    first: u64,
    last: u64,
}

#[derive(BorshDeserialize, BorshSerialize)]
struct PlanInput {
    duty: Duty,
    tokens: Vec<u32>,
}

#[derive(BorshDeserialize, BorshSerialize)]
struct WeightWitness {
    first: u64,
    bytes: Vec<u8>,
    proof: Vec<Hash>,
}

#[derive(BorshDeserialize, BorshSerialize)]
struct Witness {
    duty: Duty,
    token: u32,
    ubatch: u32,
    sequence_root: Hash,
    position_roots: Vec<Hash>,
    leaves: Vec<Hash>,
    captures: Vec<Vec<u8>>,
    weights: Vec<WeightWitness>,
}

struct ResidualPlan {
    capture: Plan,
    layer: u64,
    product: u64,
    chunk: u64,
    row: u64,
    source: Option<u32>,
    post: Option<u64>,
    bias: Option<u64>,
}

fn draw_plan(
    duty: &Duty,
    tier: &TierCtx,
    ctx: &ChainCtx,
    entry: impl Fn(u64) -> Option<Entry>,
) -> Option<ResidualPlan> {
    let resp = ResponseCtx {
        trace_root: [0; 32],
        n_pos: duty.positions,
        n_prompt: duty.positions,
    };
    let random = draw::point(&duty.seed, chain::RESID_POINT);
    let site = chain::resid_site(random[1], 2 * u64::from(ctx.n_layers));
    let layer = site / 2;
    let attn = site.is_multiple_of(2);
    let kind = if attn { Resid::Attn } else { Resid::Out };
    let position = u32::try_from(chain::resid_position(ctx, &resp, layer, random[0]).ok()?).ok()?;
    let layer_entry = u64::from(ctx.layer_base) + layer;
    let Chain::Layer(links) = entry(layer_entry)?.chain else {
        return None;
    };
    if u64::from(links.layer) != layer
        || links.moe.is_some()
        || links.hc.is_some()
        || links.engram.is_some()
        || links.looped.is_some()
        || links.split.is_some()
    {
        return None;
    }
    let product = u64::from(if attn { links.proj } else { links.down });
    let tensor = entry(product)?;
    let per = (B3_CHUNK / 4) as u64;
    let chunk = random[2].checked_rem(tensor.m.div_ceil(per))?;
    let start = chunk * per;
    let row = start + (random[3] >> 32) % per.min(tensor.m - start);
    let np = tier.n_products;
    let source = if attn {
        layer
            .checked_sub(1)
            .map(|p| chain::resid_leaf(np, p, Resid::Out) as u32)
    } else {
        Some(chain::resid_leaf(np, layer, Resid::Attn) as u32)
    };
    let mut leaves = vec![
        chain::resid_leaf(np, layer, kind) as u32,
        2 * product as u32,
        2 * product as u32 + 1,
    ];
    leaves.extend(source);
    let post = if attn {
        links.post_attn
    } else {
        links.post_ffn
    };
    Some(ResidualPlan {
        capture: Plan {
            position,
            leaves,
            weights: Vec::new(),
        },
        layer: layer_entry,
        product,
        chunk,
        row,
        source,
        post: (post != manifest::NONE).then_some(u64::from(post)),
        bias: (tensor.bias != manifest::NONE).then_some(u64::from(tensor.bias)),
    })
}

fn weight_ranges(
    plan: &ResidualPlan,
    ctx: &ChainCtx,
    token: u32,
    entry: impl Fn(u64) -> Option<Entry>,
) -> Option<Vec<WeightRange>> {
    let row_range = |rank: u64, row: u64| {
        let (first, last, _) = entry(rank)?.row_chunks(0, row)?;
        Some(WeightRange { first, last })
    };
    let fragment = |rank: u64, offset: u64, len: u64| {
        let base = entry(rank)?.chunk_base;
        Some(WeightRange {
            first: base + offset / 32,
            last: base + (offset + len.checked_sub(1)?) / 32,
        })
    };
    let mut ranges = Vec::new();
    if plan.source.is_none() {
        ranges.push(row_range(u64::from(ctx.embd_entry), u64::from(token))?);
    }
    if let Some(post) = plan.post {
        let offset = plan.chunk * B3_CHUNK as u64;
        let len = (entry(plan.product)?.m * 4)
            .checked_sub(offset)?
            .min(B3_CHUNK as u64);
        ranges.push(fragment(post, offset, len)?);
    }
    ranges.push(row_range(plan.product, plan.row)?);
    if let Some(bias) = plan.bias {
        ranges.push(fragment(bias, plan.row * 4, 4)?);
    }
    Some(ranges)
}

pub fn run(
    manifest: &Path,
    build: bool,
    input: impl Read,
    output: impl Write,
) -> Result<(), &'static str> {
    const CAP: usize = 2 << 20;
    let mut bytes = Vec::new();
    input
        .take((CAP + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read residual input")?;
    if bytes.len() > CAP {
        return Err("residual input exceeds bound");
    }
    run_bytes(
        &super::decision::read_manifest(manifest)?,
        build,
        &bytes,
        output,
    )
}

pub(crate) fn run_bytes(
    raw: &[u8],
    build: bool,
    bytes: &[u8],
    mut output: impl Write,
) -> Result<(), &'static str> {
    let mut witness = None;
    let mut tokens = None;
    let duty = if build {
        let wire = bytes
            .strip_prefix(b"NXRB")
            .ok_or("invalid residual witness framing")?;
        let decoded = Witness::try_from_slice(wire).map_err(|_| "invalid residual witness")?;
        let duty = decoded.duty.clone();
        witness = Some(decoded);
        duty
    } else {
        let wire = bytes
            .strip_prefix(b"NXRP")
            .ok_or("invalid residual plan framing")?;
        let decoded = PlanInput::try_from_slice(wire).map_err(|_| "invalid residual plan input")?;
        if decoded.tokens.len() != decoded.duty.positions as usize {
            return Err("invalid residual prompt tokens");
        }
        tokens = Some(decoded.tokens);
        decoded.duty
    };
    if duty.accepted_daa < H18_ACTIVATION_DAA || !(2..=32768).contains(&duty.positions) {
        return Err("residual duty is outside H18 or has invalid positions");
    }
    let rules =
        trace_rules(0, true, true, true, true, Lineup::H18).ok_or("Tier 0 rules unavailable")?;
    let ctx = rules.chain.as_ref().ok_or("missing chain context")?;
    let (entries, products) = manifest::read_file(raw).ok_or("invalid residual manifest")?;
    if products as u64 != rules.ctx.n_products || entries.len() as u64 != rules.ctx.n_entries {
        return Err("incorrect residual manifest geometry");
    }
    let manifest_roots = entries
        .iter()
        .map(|(_, encoded)| Entry::leaf(encoded))
        .collect::<Vec<_>>();
    if rt_range_proof(&manifest_roots, 0, 1).0 != rules.ctx.m_t {
        return Err("incorrect residual manifest root");
    }
    let entry = |rank: u64| entries.get(rank as usize).map(|(entry, _)| entry.clone());
    let mut plan =
        draw_plan(&duty, &rules.ctx, ctx, entry).ok_or("unsupported Kev-4B residual draw")?;
    if let Some(tokens) = tokens {
        let token = *tokens
            .get(plan.capture.position as usize)
            .ok_or("residual token missing")?;
        plan.capture.weights =
            weight_ranges(&plan, ctx, token, entry).ok_or("cannot plan residual weights")?;
        output
            .write_all(b"NXRC")
            .and_then(|_| plan.capture.serialize(&mut output))
            .map_err(|_| "cannot write residual capture plan")?;
        return Ok(());
    }

    let witness = witness.ok_or("missing residual witness")?;
    let ranges =
        weight_ranges(&plan, ctx, witness.token, entry).ok_or("cannot plan residual weights")?;
    let shape = chain::shape(&rules.ctx, ctx, witness.token);
    let position = plan.capture.position as usize;
    let pos_root = b3_root(&witness.position_roots);
    if witness.position_roots.len() != duty.positions as usize
        || witness.leaves.len() != shape.n_leaves as usize
        || witness.position_roots.get(position) != Some(&b3_root(&witness.leaves))
        || seq::trace_root(&pos_root, &witness.sequence_root) != duty.trace_root
        || witness.captures.len() != plan.capture.leaves.len()
    {
        return Err("residual witness differs from committed trace");
    }
    for (leaf, data) in plan.capture.leaves.iter().zip(&witness.captures) {
        if witness.leaves.get(*leaf as usize) != Some(blake3::hash(data).as_bytes()) {
            return Err("residual capture differs from committed leaf");
        }
    }
    let [dst, x, y, ..] = witness.captures.as_slice() else {
        return Err("missing residual captures");
    };
    let chunk = |leaf: u32, data: &[u8]| {
        let start = plan.chunk as usize * B3_CHUNK;
        let part = data
            .get(start..data.len().min(start + B3_CHUNK))
            .filter(|part| !part.is_empty())?;
        Some(LeafChunk {
            total_len: u32::try_from(data.len()).ok()?,
            index: u32::try_from(plan.chunk).ok()?,
            chunk: part.to_vec(),
            chunk_path: b3_chunks_proof(data, plan.chunk, 1),
            leaf_path: b3_path(&witness.leaves, leaf as usize),
        })
    };
    let entry_open = |rank: u64| {
        let (_, encoded) = entries.get(rank as usize)?;
        Some(EntryOpening {
            index: u32::try_from(rank).ok()?,
            bytes: encoded.to_vec(),
            path: rt_range_proof(&manifest_roots, rank, 1).1,
        })
    };
    let mut weights = witness.weights.into_iter();
    let mut ranges = ranges.into_iter();
    let mut take_weights = || {
        let range = ranges.next()?;
        let w = weights.next()?;
        if w.first != range.first
            || range.first > range.last
            || w.bytes.len() as u64 != (range.last - range.first + 1) * 32
            || w.proof.len() > 64
        {
            return None;
        }
        Some(ChunkRange {
            first_chunk: w.first,
            chunks: w.bytes,
            proof: w.proof,
        })
    };
    let build_proof = || -> Option<ResidOpening> {
        let src = if let Some(leaf) = plan.source {
            ResidSrc::Chunk(chunk(leaf, witness.captures.get(3)?)?)
        } else {
            let embd = u64::from(ctx.embd_entry);
            ResidSrc::Token(entry_open(embd)?, take_weights()?)
        };
        let add = if let Some(post) = plan.post {
            ResidAdd::Normed {
                y: LeafBytes {
                    bytes: y.clone(),
                    leaf_path: b3_path(&witness.leaves, plan.capture.leaves[2] as usize),
                },
                norm: (entry_open(post)?, take_weights()?),
            }
        } else {
            ResidAdd::Chunk(chunk(plan.capture.leaves[2], y)?)
        };
        let row = take_weights()?;
        let bias = match plan.bias {
            Some(rank) => Some((entry_open(rank)?, take_weights()?)),
            None => None,
        };
        Some(ResidOpening {
            response_txid: duty.response_id,
            roots: Some((pos_root, witness.sequence_root)),
            resid: ResidPoint {
                n_ubatch: witness.ubatch,
                tok: witness.token,
                pos_path: b3_path(&witness.position_roots, position),
                meta_path: b3_path(&witness.leaves, witness.leaves.len() - 1),
                layer: entry_open(plan.layer)?,
                product: entry_open(plan.product)?,
                dst: chunk(plan.capture.leaves[0], dst)?,
                src,
                add,
            },
            feed: FeedRow {
                x: x.clone(),
                x_path: b3_path(&witness.leaves, plan.capture.leaves[1] as usize),
                row,
                bias,
            },
            expert: None,
        })
    };
    let mut build_proof = build_proof;
    let proof = build_proof().ok_or("cannot assemble residual witness")?;
    if weights.next().is_some() || ranges.next().is_some() {
        return Err("trailing residual weight witnesses");
    }
    let response = ResponseCtx {
        trace_root: pos_root,
        n_prompt: duty.positions,
        n_pos: duty.positions,
    };
    chain::verify_resid_opening(&rules.ctx, ctx, &response, &duty.seed, &proof)
        .map_err(|_| "official residual proof verification failed")?;
    let body = proof.encode();
    if body.len() + 33 > MAX_BODY_LEN {
        return Err("residual piece exceeds seeded envelope");
    }
    output
        .write_all(&body)
        .map_err(|_| "cannot write residual opening")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    #[ignore = "requires the official H18 Tier 0 manifest"]
    fn rejects_residual_witness_when_committed_roots_or_rows_differ() {
        let manifest = std::env::var_os("NEXUS_KEV_MANIFEST").expect("Kev manifest");
        let leaves = vec![[0; 32]; 563];
        let position_roots = vec![b3_root(&leaves); 43];
        let sequence_root = [7; 32];
        let mut witness = Witness {
            duty: Duty {
                accepted_daa: H18_ACTIVATION_DAA,
                response_id: [7; 32],
                seed: [9; 32],
                trace_root: [8; 32],
                positions: 43,
            },
            token: 10,
            ubatch: 43,
            sequence_root,
            position_roots,
            leaves,
            captures: vec![vec![0; B3_CHUNK]; 4],
            weights: vec![],
        };
        let attempt = |witness: &Witness| {
            let frame = [b"NXRB".as_slice(), &borsh::to_vec(witness).unwrap()].concat();
            run(Path::new(&manifest), true, frame.as_slice(), Vec::new())
        };
        assert_eq!(
            attempt(&witness),
            Err("residual witness differs from committed trace")
        );
        witness.duty.trace_root =
            seq::trace_root(&b3_root(&witness.position_roots), &sequence_root);
        let raw = super::super::decision::read_manifest(Path::new(&manifest)).unwrap();
        let (entries, _) = manifest::read_file(&raw).unwrap();
        let rules = trace_rules(0, true, true, true, true, Lineup::H18).unwrap();
        let plan = draw_plan(
            &witness.duty,
            &rules.ctx,
            rules.chain.as_ref().unwrap(),
            |rank| entries.get(rank as usize).map(|(entry, _)| entry.clone()),
        )
        .unwrap();
        witness.captures.truncate(plan.capture.leaves.len());
        assert_eq!(
            attempt(&witness),
            Err("residual capture differs from committed leaf")
        );
    }

    #[test]
    #[ignore = "requires the official H18 Tier 0 manifest"]
    fn plans_both_residual_halves_for_every_kev_layer() {
        let manifest = std::env::var_os("NEXUS_KEV_MANIFEST").expect("Kev manifest");
        let raw = super::super::decision::read_manifest(Path::new(&manifest)).unwrap();
        let (entries, _) = manifest::read_file(&raw).unwrap();
        let entry = |rank: u64| entries.get(rank as usize).map(|(entry, _)| entry.clone());
        let rules = trace_rules(0, true, true, true, true, Lineup::H18).unwrap();
        let ctx = rules.chain.as_ref().unwrap();
        let mut sites = BTreeSet::new();
        for nonce in 0u32..2048 {
            let duty = Duty {
                accepted_daa: H18_ACTIVATION_DAA,
                response_id: [7; 32],
                seed: *blake3::hash(&nonce.to_le_bytes()).as_bytes(),
                trace_root: [8; 32],
                positions: 43,
            };
            let plan = draw_plan(&duty, &rules.ctx, ctx, entry)
                .unwrap_or_else(|| panic!("unsupported draw {nonce}"));
            sites.insert((plan.layer, plan.product));
            assert!(plan.capture.position < duty.positions);
            assert!(plan.capture.leaves.iter().all(|index| *index < 563));
            let ranges = weight_ranges(&plan, ctx, 10, entry).unwrap();
            assert!(ranges
                .iter()
                .all(|r| r.first <= r.last && r.last < rules.ctx.n_chunks));
            if sites.len() == 2 * ctx.n_layers as usize {
                let frame = [
                    b"NXRP".as_slice(),
                    &borsh::to_vec(&PlanInput {
                        duty,
                        tokens: vec![10; 43],
                    })
                    .unwrap(),
                ]
                .concat();
                let mut out = Vec::new();
                run(Path::new(&manifest), false, frame.as_slice(), &mut out).unwrap();
                let decoded = Plan::try_from_slice(out.strip_prefix(b"NXRC").unwrap()).unwrap();
                assert_eq!(decoded.position, plan.capture.position);
                assert_eq!(decoded.leaves, plan.capture.leaves);
                assert_eq!(decoded.weights.len(), ranges.len());
                break;
            }
        }
        assert_eq!(sites.len(), 2 * ctx.n_layers as usize);
    }
}
