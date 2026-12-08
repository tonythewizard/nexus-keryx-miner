//! Dense attention audit capture planner for the pinned H18 Kev-4B model.
use super::recurrent::{open_seq_span, PositionCapture, SequenceCapture, SequenceSpan};
use borsh::{BorshDeserialize, BorshSerialize};
use keryx_consensus_core::config::params::{trace_rules, Lineup, H18_ACTIVATION_DAA};
use keryx_verifiable_inference::{
    attn_blocks::{
        encode_partials, layer_block_params_out, partial_len, partial_opening, partials_root,
        pick_partials, BlockTree,
    },
    chain::{self, ChainCtx, ATTN_POINT},
    draw,
    manifest::{self, AttnLinks, Chain, Entry},
    merkle::{b3_chunks_proof, b3_path, b3_root, rt_range_proof, B3_CHUNK},
    opening::{AttnOpening, ChunkRange, EntryOpening, LeafBytes, LeafChunk, MAX_BODY_LEN},
    quant::{dequant_row, Q8_0},
    seq::{self, SeqSpan},
    verify::{ResponseCtx, TierCtx},
};
use std::{
    io::{Read, Write},
    path::Path,
};

#[derive(Clone, BorshDeserialize, BorshSerialize)]
struct Duty {
    accepted_daa: u64,
    response_id: [u8; 32],
    seed: [u8; 32],
    trace_root: [u8; 32],
    positions: u32,
    path: Vec<u64>,
}

#[derive(BorshDeserialize, BorshSerialize)]
struct Plan {
    layer: u32,
    query: u32,
    query_head: u32,
    kv_head: u32,
    anchor: Option<u32>,
    captures: Vec<(u32, u32)>,
    spans: Vec<SequenceSpan>,
    weights: Vec<(u64, u64)>,
}

struct Draw {
    plan: Plan,
    attn: AttnLinks,
    projection: u32,
    tree: BlockTree,
    first: u64,
    end: u64,
    weight_entries: Vec<u32>,
}

/// Verify the encoded phase against the node rules and the previously accepted partials root.
fn verify_phase_body(
    tier: &TierCtx,
    ctx: &ChainCtx,
    response: &ResponseCtx,
    response_id: &[u8; 32],
    seed: &[u8; 32],
    path: &[u64],
    parent_root: Option<&[u8; 32]>,
    body: &[u8],
) -> Result<chain::AttnStep, &'static str> {
    use keryx_verifiable_inference::{dsv41, opening};
    let body = opening::inner_body(body).ok_or("malformed attention envelope")?;
    if body.get(1..33) != Some(response_id) {
        return Err("attention response mismatch");
    }
    if let Some(phase) = opening::CompAttnOpening::decode(&body) {
        return dsv41::verify_comp_attn_phase(tier, ctx, response, seed, path, parent_root, &phase)
            .map_err(|_| "official compressed attention verification failed");
    }
    let phase = AttnOpening::decode(&body).ok_or("malformed attention phase")?;
    chain::verify_attn_phase(tier, ctx, response, seed, path, parent_root, &phase)
        .map_err(|_| "official attention phase verification failed")
}

fn draw_plan(duty: &Duty, ctx: &ChainCtx, entry: impl Fn(u64) -> Option<Entry>) -> Option<Draw> {
    let resp = ResponseCtx {
        trace_root: duty.trace_root,
        n_prompt: duty.positions,
        n_pos: duty.positions,
    };
    let random = draw::point(&duty.seed, ATTN_POINT);
    let slot = random[1].checked_rem(u64::from(ctx.n_attn))?;
    let (layer, links, projection) = (0..u64::from(ctx.n_layers)).find_map(|index| {
        let rank = u64::from(ctx.layer_base) + index;
        let Chain::Layer(layer) = entry(rank)?.chain else {
            return None;
        };
        let attn = layer.attn.filter(|a| u64::from(a.slot) == slot)?;
        Some((index, (attn, layer.dsa, layer.rel), layer.proj))
    })?;
    let (attn, dsa, relative) = links;
    if attn.mla_rank != 0 || dsa.is_some() || relative.is_some() {
        return None;
    }
    let query = chain::resid_position(ctx, &resp, layer, random[0]).ok()?;
    let kv_heads = u64::from(attn.n_head_kv);
    let groups = u64::from(attn.n_head).checked_div(kv_heads)?;
    let kv_head = random[2].checked_rem(kv_heads)?;
    let query_head = kv_head * groups + (random[2] / kv_heads).checked_rem(groups)?;
    let start = if attn.swa_window > 0 {
        (query + 1).saturating_sub(u64::from(attn.swa_window))
    } else {
        0
    };
    let hd = attn.head_dim as usize;
    let row = hd / 32 * 34;
    let (capacity, branch) =
        layer_block_params_out(row * 2, partial_len(hd), false, attn.n_head as usize * hd)?;
    let tree = BlockTree::new(start, query + 1, capacity, branch)?;
    let (first, end) = tree.node(&duty.path)?;
    let anchor = (duty.path.len() as u32 == tree.depth())
        .then_some(first + random[3].checked_rem(end - first)?);
    let mut captures = vec![(query as u32, 2 * attn.q + 1)];
    if duty.path.is_empty() {
        captures.push((query as u32, 2 * projection));
    }
    if let Some(position) = anchor {
        captures.push((position as u32, 2 * attn.k + 1));
        if attn.k != attn.v {
            captures.push((position as u32, 2 * attn.v + 1));
        }
    }
    if captures
        .iter()
        .any(|&(position, leaf)| position >= duty.positions || leaf >= 563)
    {
        return None;
    }
    let layout = chain::seq_layout(ctx);
    let row = row as u64;
    let total = u64::from(duty.positions);
    let mut spans = vec![
        SequenceSpan::new(
            layout.kcache(slot, kv_head)?,
            total * row,
            first * row,
            end * row,
        )?,
        SequenceSpan::new(
            layout.vcache(slot, kv_head)?,
            total * row,
            first * row,
            end * row,
        )?,
    ];
    if duty.path.is_empty() {
        let lse = (query * groups + query_head - kv_head * groups) * 4;
        spans.push(SequenceSpan::new(
            layout.lse(slot, kv_head)?,
            total * groups * 4,
            lse,
            lse + 4,
        )?);
    }
    let mut weights = Vec::new();
    let mut weight_entries = Vec::new();
    for (rank, elements) in [
        (attn.q_norm, hd as u64),
        (attn.k_norm, hd as u64),
        (attn.rope_freqs, u64::from(attn.n_rot / 2)),
    ] {
        if rank != manifest::NONE {
            let first = entry(u64::from(rank))?.chunk_base;
            let last = first + (4 * elements).checked_sub(1)? / 32;
            weights.push((first, last));
            weight_entries.push(rank);
        }
    }
    Some(Draw {
        plan: Plan {
            layer: layer as u32,
            query: query as u32,
            query_head: query_head as u32,
            kv_head: kv_head as u32,
            anchor: anchor.map(|p| p as u32),
            captures,
            spans,
            weights,
        },
        attn,
        projection,
        tree,
        first,
        end,
        weight_entries,
    })
}

type Hash = [u8; 32];

#[derive(BorshDeserialize)]
struct Witness {
    duty: Duty,
    position_roots: Vec<Hash>,
    sequence_roots: Vec<Hash>,
    captures: Vec<PositionCapture>,
    spans: Vec<SequenceCapture>,
    weights: Vec<(u64, Vec<u8>, Vec<Hash>)>,
    parent_root: Option<Hash>,
    parent_partials: Vec<u8>,
}

fn assemble(
    draw: Draw,
    witness: Witness,
    tier: &TierCtx,
    ctx: &ChainCtx,
    entry_open: impl Fn(u64) -> Option<EntryOpening>,
) -> Result<Vec<u8>, &'static str> {
    let n = witness.duty.positions as usize;
    let plan = &draw.plan;
    let path = &witness.duty.path;
    if witness.position_roots.len() != n
        || witness.sequence_roots.len() != 2304
        || witness.captures.len() != plan.captures.len()
        || witness.spans.len() != plan.spans.len()
        || witness.weights.len() != plan.weights.len()
    {
        return Err("invalid attention witness geometry");
    }
    let pos_root = b3_root(&witness.position_roots);
    let seq_root = b3_root(&witness.sequence_roots);
    if seq::trace_root(&pos_root, &seq_root) != witness.duty.trace_root {
        return Err("attention witness differs from committed trace");
    }
    for (&(position, leaf), capture) in plan.captures.iter().zip(&witness.captures) {
        if capture.leaves.len() != 563
            || witness.position_roots.get(position as usize) != Some(&b3_root(&capture.leaves))
            || capture.leaves.get(leaf as usize) != Some(blake3::hash(&capture.bytes).as_bytes())
        {
            return Err("attention capture differs from committed leaf");
        }
    }
    let hd = usize::try_from(draw.attn.head_dim).map_err(|_| "invalid attention head dimension")?;
    let (parent, parent_path) = match (path.last(), witness.parent_root) {
        (None, None) if witness.parent_partials.is_empty() => Default::default(),
        (Some(child), Some(root)) if partials_root(&witness.parent_partials, hd) == Some(root) => {
            partial_opening(&witness.parent_partials, hd, *child as usize)
                .ok_or("missing attention parent partial")?
        }
        _ => return Err("attention parent does not match canonical partial root"),
    };
    let q_width = hd * (1 + draw.attn.gated as usize);
    let chunks = |index: usize, first: usize, count: usize| -> Option<Vec<LeafChunk>> {
        let capture = witness.captures.get(index)?;
        let (_, leaf) = *plan.captures.get(index)?;
        let at = first.checked_mul(4)?;
        let end = at.checked_add(count.checked_mul(4)?)?;
        if end > capture.bytes.len() || at >= end {
            return None;
        }
        let leaf_path = b3_path(&capture.leaves, leaf as usize);
        (at / B3_CHUNK..=(end - 1) / B3_CHUNK)
            .map(|chunk| {
                let start = chunk * B3_CHUNK;
                Some(LeafChunk {
                    index: u32::try_from(chunk).ok()?,
                    total_len: u32::try_from(capture.bytes.len()).ok()?,
                    chunk: capture.bytes[start..capture.bytes.len().min(start + B3_CHUNK)].to_vec(),
                    chunk_path: b3_chunks_proof(&capture.bytes, chunk as u64, 1),
                    leaf_path: leaf_path.clone(),
                })
            })
            .collect()
    };
    let q = chunks(0, plan.query_head as usize * q_width, q_width)
        .ok_or("invalid attention query span")?;
    let root_phase = path.is_empty();
    let out = if root_phase {
        let capture = &witness.captures[1];
        LeafBytes {
            bytes: capture.bytes.clone(),
            leaf_path: b3_path(&capture.leaves, plan.captures[1].1 as usize),
        }
    } else {
        LeafBytes::default()
    };
    let (anchor_pos_path, anchor_k, anchor_v) = if let Some(position) = plan.anchor {
        let index = 1 + usize::from(root_phase);
        let at = plan.kv_head as usize * hd;
        let key = chunks(index, at, hd).ok_or("invalid attention anchor key")?;
        let value = if draw.attn.k == draw.attn.v {
            Vec::new()
        } else {
            chunks(index + 1, at, hd).ok_or("invalid attention anchor value")?
        };
        (
            b3_path(&witness.position_roots, position as usize),
            key,
            value,
        )
    } else {
        Default::default()
    };
    let mut spans = Vec::new();
    for (span, capture) in plan.spans.iter().zip(witness.spans) {
        spans.push(open_seq_span(span, capture, &witness.sequence_roots)?);
    }
    let mut spans = spans.into_iter();
    let kcache = spans.next().ok_or("missing attention key cache")?;
    let vcache = spans.next().ok_or("missing attention value cache")?;
    let lse = if root_phase {
        spans.next().ok_or("missing attention mass cache")?
    } else {
        SeqSpan::default()
    };
    let mut norms = Vec::new();
    for ((&(lo, hi), (first, chunks, proof)), rank) in plan
        .weights
        .iter()
        .zip(witness.weights)
        .zip(draw.weight_entries)
    {
        if first != lo || chunks.len() as u64 != (hi - lo + 1) * 32 || proof.len() > 64 {
            return Err("invalid attention weight witness");
        }
        let entry = entry_open(u64::from(rank)).ok_or("missing attention norm entry")?;
        norms.push((
            entry,
            ChunkRange {
                first_chunk: first,
                chunks,
                proof,
            },
        ));
    }
    let full = AttnOpening {
        response_txid: witness.duty.response_id,
        pos_root,
        seq_root,
        layer: entry_open(u64::from(ctx.layer_base) + u64::from(plan.layer))
            .ok_or("missing attention layer")?,
        q_entry: entry_open(u64::from(draw.attn.q)).ok_or("missing attention query entry")?,
        o_entry: if root_phase {
            entry_open(u64::from(draw.projection)).ok_or("missing attention output entry")?
        } else {
            EntryOpening::default()
        },
        norms,
        pos_path: b3_path(&witness.position_roots, plan.query as usize),
        q,
        out,
        kcache,
        vcache,
        anchor_pos_path,
        anchor_k,
        anchor_v,
        path: path.clone(),
        parent,
        parent_path,
        lse,
        ..Default::default()
    };
    let response = ResponseCtx {
        trace_root: witness.duty.trace_root,
        n_prompt: witness.duty.positions,
        n_pos: witness.duty.positions,
    };
    let verify = |opening: &AttnOpening| {
        chain::verify_attn_phase(
            tier,
            ctx,
            &response,
            &witness.duty.seed,
            path,
            witness.parent_root.as_ref(),
            opening,
        )
    };
    let opening = if plan.anchor.is_some() {
        full
    } else {
        let (q, scale) = chain::attn_query(tier, ctx, &response, &witness.duty.seed, &full)
            .map_err(|_| "official attention query verification failed")?;
        let row = hd / 32 * 34;
        let decode = |span: &SeqSpan| -> Option<Vec<Vec<f32>>> {
            let offset =
                (draw.first as usize * row).checked_sub(span.first_chunk as usize * B3_CHUNK)?;
            let end = offset + (draw.end - draw.first) as usize * row;
            span.bytes
                .get(offset..end)?
                .chunks_exact(row)
                .map(|bytes| dequant_row(Q8_0, bytes, hd))
                .collect()
        };
        let keys = decode(&full.kcache).ok_or("invalid attention key cache rows")?;
        let values = decode(&full.vcache).ok_or("invalid attention value cache rows")?;
        let phase = |partials| {
            let base = AttnOpening {
                response_txid: full.response_txid,
                pos_root,
                seq_root,
                layer: full.layer.clone(),
                path: path.clone(),
                parent: full.parent.clone(),
                parent_path: full.parent_path.clone(),
                partials,
                ..Default::default()
            };
            if root_phase {
                AttnOpening {
                    q_entry: full.q_entry.clone(),
                    o_entry: full.o_entry.clone(),
                    pos_path: full.pos_path.clone(),
                    q: full.q.clone(),
                    out: full.out.clone(),
                    lse: full.lse.clone(),
                    ..base
                }
            } else {
                base
            }
        };
        let partials = pick_partials(
            &q,
            scale,
            &keys,
            &values,
            draw.first,
            &draw.tree,
            path,
            |parts| verify(&phase(encode_partials(parts))).is_ok(),
        )
        .ok_or("no verified attention partials")?;
        phase(partials)
    };
    let body = opening.encode();
    if body.len() + 33 > MAX_BODY_LEN {
        return Err("attention piece exceeds seeded envelope");
    }
    verify_phase_body(
        tier, ctx, &response, &witness.duty.response_id, &witness.duty.seed, path,
        witness.parent_root.as_ref(), &body,
    )?;
    Ok(body)
}

pub fn run(
    manifest: &Path,
    build: bool,
    input: impl Read,
    output: impl Write,
) -> Result<(), &'static str> {
    let cap = if build { 8 << 20 } else { 512 };
    let mut bytes = Vec::new();
    input
        .take((cap + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read attention duty")?;
    if bytes.len() > cap {
        return Err("attention frame exceeds bound");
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
    let pool = bytes.starts_with(b"NXAU");
    let (duty, witness) = if build {
        let frame = bytes
            .strip_prefix(if pool { b"NXAU" } else { b"NXAB" })
            .ok_or("invalid attention witness framing")?;
        let witness = Witness::try_from_slice(frame).map_err(|_| "invalid attention witness")?;
        (witness.duty.clone(), Some(witness))
    } else {
        let frame = bytes
            .strip_prefix(b"NXAP")
            .ok_or("invalid attention duty framing")?;
        (
            Duty::try_from_slice(frame).map_err(|_| "invalid attention duty")?,
            None,
        )
    };
    if duty.accepted_daa < H18_ACTIVATION_DAA
        || !(2..=32768).contains(&duty.positions)
        || duty.path.len() > 16
    {
        return Err("attention duty is outside H18 or has an invalid shape");
    }
    let rules =
        trace_rules(0, true, true, true, true, Lineup::H18).ok_or("Tier 0 rules unavailable")?;
    let ctx = rules.chain.as_ref().ok_or("missing chain context")?;
    let (entries, products) = manifest::read_file(raw).ok_or("invalid attention manifest")?;
    if products as u64 != rules.ctx.n_products || entries.len() as u64 != rules.ctx.n_entries {
        return Err("incorrect attention manifest geometry");
    }
    let roots = entries
        .iter()
        .map(|(_, encoded)| Entry::leaf(encoded))
        .collect::<Vec<_>>();
    if rt_range_proof(&roots, 0, 1).0 != rules.ctx.m_t {
        return Err("incorrect attention manifest root");
    }
    let draw = draw_plan(&duty, ctx, |rank| {
        entries.get(rank as usize).map(|(entry, _)| entry.clone())
    })
    .ok_or("unsupported Kev-4B attention phase")?;
    if let Some(mut witness) = witness {
        if pool && !duty.path.is_empty() && witness.parent_root.is_none() {
            witness.parent_root = partials_root(&witness.parent_partials, draw.attn.head_dim as usize);
        }
        let body = assemble(draw, witness, &rules.ctx, ctx, |rank| {
            let (_, bytes) = entries.get(rank as usize)?;
            Some(EntryOpening {
                index: u32::try_from(rank).ok()?,
                bytes: bytes.to_vec(),
                path: rt_range_proof(&roots, rank, 1).1,
            })
        })?;
        return output
            .write_all(&body)
            .map_err(|_| "cannot write attention opening");
    }
    output
        .write_all(b"NXAC")
        .and_then(|_| {
            (&draw.plan.captures, &draw.plan.spans, &draw.plan.weights).serialize(&mut output)
        })
        .map_err(|_| "cannot write attention capture plan")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    #[ignore = "requires the official H18 Tier 0 manifest"]
    fn plans_all_attention_layers_and_resolves_child_paths() {
        let manifest = std::env::var_os("NEXUS_KEV_MANIFEST").expect("Kev manifest");
        let raw = super::super::decision::read_manifest(Path::new(&manifest)).unwrap();
        let rules = trace_rules(0, true, true, true, true, Lineup::H18).unwrap();
        let ctx = rules.chain.as_ref().unwrap();
        let (entries, _) = manifest::read_file(&raw).unwrap();
        let entry = |rank: u64| entries.get(rank as usize).map(|(entry, _)| entry.clone());
        let mut layers = BTreeSet::new();
        let mut saw_child = false;
        for nonce in 0u32..256 {
            let mut duty = Duty {
                accepted_daa: H18_ACTIVATION_DAA,
                positions: 4096,
                response_id: [1; 32],
                trace_root: [2; 32],
                path: vec![],
                seed: *blake3::hash(&nonce.to_le_bytes()).as_bytes(),
            };
            let root = draw_plan(&duty, ctx, entry).unwrap().plan;
            layers.insert(root.layer);
            assert_eq!(root.spans.len(), 3);
            if root.anchor.is_none() {
                while duty.path.len() < 16 {
                    duty.path.push(0);
                    let child = draw_plan(&duty, ctx, entry).unwrap().plan;
                    assert_eq!(child.spans.len(), 2);
                    if let Some(anchor) = child.anchor {
                        assert!(anchor <= root.query);
                        saw_child = true;
                        break;
                    }
                }
            }
            duty.path.push(u64::MAX);
            assert!(draw_plan(&duty, ctx, entry).is_none());
        }
        assert_eq!(layers.len(), 8);
        assert!(saw_child);
    }
}

#[cfg(test)]
mod h18_verifier_parity {
    use super::{chain::AttnStep, verify_phase_body};
    use keryx_verifiable_inference::{
        attn_blocks::{layer_block_params_out, out_row_len, set_test_budget, OUT_ALLOWANCE},
        dsv41kit::{build_attn, AttnFault, A_BUDGET},
        manifest,
        opening::{self, CompAttnOpening},
    };

    #[test]
    fn compressed_attention_continues_after_wire_round_trip() {
        let kit = build_attn(AttnFault::None);
        set_test_budget(A_BUDGET);
        let seed = (0..40u32)
            .map(|n| *blake3::hash(&n.to_le_bytes()).as_bytes())
            .find(|seed| !kit.open(seed, &[], None).partials.is_empty())
            .expect("fixture must draw a multi-phase attention opening");
        let body = kit.open(&seed, &[], None).encode();
        let root_phase = CompAttnOpening::decode(&body).unwrap();
        let verify = |path: &[u64], parent_root: Option<&[u8; 32]>, bytes: &[u8]| {
            verify_phase_body(&kit.tier, &kit.ctx, &kit.resp(), &root_phase.response_txid,
                              &seed, path, parent_root, bytes)
        };
        let AttnStep::Next { root, .. } = verify(&[], None, &body).unwrap() else {
            panic!("expected a continuation");
        };
        let child = kit.open(&seed, &[0], Some(&root_phase.partials)).encode();
        let envelope = opening::seeded(&child, &[3; 32]).unwrap();
        assert_eq!(opening::attn_path(&envelope), Some(vec![0]));
        assert!(verify(&[0], Some(&root), &envelope).is_ok());
        assert!(verify(&[0], Some(&[0; 32]), &envelope).is_err());
        assert!(kit.walk(&seed).unwrap() >= 1);
    }

    #[test]
    fn wide_output_projection_reduces_the_phase_budget() {
        set_test_budget(48 * 1024);
        let last_small = OUT_ALLOWANCE / 36 * 32;
        let first_wide = last_small + 32;
        assert!(out_row_len(last_small) <= OUT_ALLOWANCE);
        assert!(out_row_len(first_wide) > OUT_ALLOWANCE);
        let small = layer_block_params_out(256, 256, false, last_small).unwrap();
        let wide = layer_block_params_out(256, 256, false, first_wide).unwrap();
        assert!(wide.0 < small.0 && wide.1 < small.1);
        assert_eq!(manifest::LINK_MIX_HEAD, 26);
        assert_eq!(manifest::LINK_HC_HEAD_PRE, 28);
    }
}
