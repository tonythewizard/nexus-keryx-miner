//! Recurrent audit planning for the pinned H18 Kev-4B model.
use borsh::{BorshDeserialize, BorshSerialize};
use keryx_consensus_core::config::params::{trace_rules, Lineup, H18_ACTIVATION_DAA};
use keryx_verifiable_inference::{
    chain::{self, ChainCtx},
    draw,
    manifest::{self, Chain, Entry, RecurLinks},
    merkle::{
        b3_chunk_cv, b3_chunks_proof, b3_path, b3_range_proof, b3_root, rt_range_proof, B3_CHUNK,
    },
    opening::{
        ChunkRange, EntryOpening, LeafBytes, LeafChunk, RecurOpening, RecurTap, MAX_BODY_LEN,
    },
    recur::{verify_recur_point, RECUR_POINT, RECUR_ROWS},
    seq::{self, SeqSpan},
    verify::{ResponseCtx, TierCtx},
};
use std::{
    io::{Read, Write},
    path::Path,
};

const CHUNK: u64 = B3_CHUNK as u64;

#[derive(Clone, BorshDeserialize, BorshSerialize)]
struct Duty {
    accepted_daa: u64,
    response_id: [u8; 32],
    seed: [u8; 32],
    trace_root: [u8; 32],
    positions: u32,
}

#[derive(BorshDeserialize, BorshSerialize)]
pub(crate) struct SequenceSpan {
    pub(crate) leaf: u32,
    pub(crate) total: u64,
    pub(crate) lo: u64,
    pub(crate) hi: u64,
}

impl SequenceSpan {
    pub(crate) fn new(leaf: u64, total: u64, lo: u64, hi: u64) -> Option<Self> {
        (lo < hi && hi <= total).then_some(Self {
            leaf: u32::try_from(leaf).ok()?,
            total,
            lo: lo / CHUNK * CHUNK,
            hi: total.min(hi.div_ceil(CHUNK) * CHUNK),
        })
    }
}

#[derive(BorshDeserialize, BorshSerialize)]
struct Plan {
    captures: Vec<(u32, u32)>,
    spans: Vec<SequenceSpan>,
    weights: Vec<(u64, u64)>,
}

struct Draw {
    layer: u64,
    segment: u64,
    first: u64,
    end: u64,
    head: u64,
    offsets: [u64; 3],
    links: RecurLinks,
    projection: u32,
    plan: Plan,
}

fn plan_duty(
    duty: &Duty,
    tier: &TierCtx,
    chain: &ChainCtx,
    entry: impl Fn(u64) -> Option<Entry>,
) -> Option<Draw> {
    let n = u64::from(duty.positions);
    let random = draw::point(&duty.seed, RECUR_POINT);
    let slot = random[1].checked_rem(u64::from(chain.n_recur))?;
    let (layer, links, projection) = (0..u64::from(chain.n_layers)).find_map(|index| {
        let rank = u64::from(chain.layer_base) + index;
        let Chain::Layer(layer) = entry(rank)?.chain else {
            return None;
        };
        let links = layer.recur.filter(|r| u64::from(r.slot) == slot)?;
        Some((rank, links, layer.proj))
    })?;
    // Kev-4B uses the fused Q/K/V gated-delta path. Other recurrent model
    // families use different capture and convolution layouts.
    if manifest::per_key_decay(links.kind) {
        return None;
    }
    let hd = u64::from(links.head_dim);
    let interval = u64::from(links.interval);
    let head = random[2].checked_rem(u64::from(links.n_v_heads))?;
    let segment = random[0].checked_rem(n.div_ceil(interval))?;
    let (first, end) = (segment * interval, ((segment + 1) * interval).min(n));
    let anchor = first + (random[3] >> 32) % (end - first);
    let row = random[3].checked_rem(hd / RECUR_ROWS)? * RECUR_ROWS;
    let nk = u64::from(links.n_k_heads);
    let hk = head.checked_rem(nk)?;
    let offsets = [hk * hd, (nk + hk) * hd, 2 * nk * hd + head * hd];
    let taps = (anchor + 1).min(u64::from(links.conv_len));
    let mut captures = (anchor + 1 - taps..=anchor)
        .map(|p| (p as u32, 2 * links.q + 1))
        .collect::<Vec<_>>();
    captures.extend([
        (anchor as u32, 2 * links.beta + 1),
        (anchor as u32, 2 * links.decay + 1),
        (anchor as u32, 2 * links.gate + 1),
        (anchor as u32, 2 * projection),
    ]);
    if captures
        .iter()
        .any(|&(position, leaf)| position >= duty.positions || leaf >= 563)
    {
        return None;
    }
    let layout = chain::seq_layout(chain);
    let record_len = seq::record_len(links.kind, hd as usize) as u64;
    let mut spans = vec![SequenceSpan::new(
        layout.record(slot, head)?,
        n * record_len,
        first * record_len,
        end * record_len,
    )?];
    let checkpoint = layout.checkpoint(slot, head)?;
    let checkpoint_len = seq::checkpoint_len(hd, n, interval);
    for (needed, index) in [
        (segment > 0, segment),
        (end - first == interval, segment + 1),
    ] {
        if needed {
            let (lo, hi) = seq::checkpoint_rows(hd, index, row, RECUR_ROWS);
            spans.push(SequenceSpan::new(checkpoint, checkpoint_len, lo, hi)?);
        }
    }

    let fragment = |rank: u32, offset: u64, len: u64| {
        let base = entry(u64::from(rank))?.chunk_base;
        let lo = base + offset / 32;
        let hi = base + (offset + len.checked_sub(1)?) / 32;
        (lo <= hi && hi < tier.n_chunks).then_some((lo, hi))
    };
    let conv = u64::from(links.conv_len);
    let mut weights = [links.conv_q, links.conv_k, links.conv_v]
        .into_iter()
        .zip(offsets)
        .map(|(entry, offset)| fragment(entry, 4 * offset * conv, 4 * hd * conv))
        .collect::<Option<Vec<_>>>()?;
    weights.push(fragment(links.dt, 4 * head, 4)?);
    weights.push(fragment(links.a, 4 * head, 4)?);
    weights.push(fragment(links.norm, 0, 4 * hd)?);
    Some(Draw {
        layer,
        segment,
        first,
        end,
        head,
        offsets,
        links,
        projection,
        plan: Plan {
            captures,
            spans,
            weights,
        },
    })
}

type Hash = [u8; 32];

#[derive(BorshDeserialize, BorshSerialize)]
pub(crate) struct PositionCapture {
    pub(crate) leaves: Vec<Hash>,
    pub(crate) bytes: Vec<u8>,
}

#[derive(BorshDeserialize, BorshSerialize)]
pub(crate) struct SequenceCapture {
    pub(crate) bytes: Vec<u8>,
    pub(crate) chunks: Vec<Hash>,
}

#[derive(BorshDeserialize, BorshSerialize)]
struct Witness {
    duty: Duty,
    positions: Vec<Hash>,
    sequence: Vec<Hash>,
    captures: Vec<PositionCapture>,
    spans: Vec<SequenceCapture>,
    weights: Vec<(u64, Vec<u8>, Vec<Hash>)>,
}

pub(crate) fn open_seq_span(
    span: &SequenceSpan,
    capture: SequenceCapture,
    sequence: &[Hash],
) -> Result<SeqSpan, &'static str> {
    let first = span.lo / CHUNK;
    let count = (span.hi - span.lo).div_ceil(CHUNK);
    let chunks = span.total.div_ceil(CHUNK);
    let expected = sequence
        .get(span.leaf as usize)
        .ok_or("recurrent sequence leaf out of range")?;
    if capture.bytes.len() as u64 != span.hi - span.lo {
        return Err("invalid recurrent sequence bytes");
    }
    let chunk_proof = if chunks == 1 {
        if blake3::hash(&capture.bytes).as_bytes() != expected {
            return Err("recurrent sequence chunk differs from committed leaf");
        }
        Vec::new()
    } else {
        if capture.chunks.len() as u64 != chunks
            || &b3_root(&capture.chunks) != expected
            || capture
                .bytes
                .chunks(B3_CHUNK)
                .enumerate()
                .any(|(i, bytes)| {
                    b3_chunk_cv(bytes, first + i as u64) != capture.chunks[first as usize + i]
                })
        {
            return Err("recurrent sequence replay differs from committed leaf");
        }
        b3_range_proof(&capture.chunks, first, count)
    };
    Ok(SeqSpan {
        first_chunk: first as u32,
        bytes: capture.bytes,
        chunk_proof,
        leaf_path: b3_path(sequence, span.leaf as usize),
    })
}

fn assemble(
    draw: Draw,
    witness: Witness,
    tier: &TierCtx,
    ctx: &ChainCtx,
    entry_open: impl Fn(u64) -> Option<EntryOpening>,
) -> Result<Vec<u8>, &'static str> {
    let n = witness.duty.positions as usize;
    if witness.positions.len() != n
        || witness.sequence.len() != 2304
        || witness.captures.len() != draw.plan.captures.len()
        || witness.spans.len() != draw.plan.spans.len()
        || witness.weights.len() != draw.plan.weights.len()
    {
        return Err("invalid recurrent witness geometry");
    }
    let pos_root = b3_root(&witness.positions);
    let seq_root = b3_root(&witness.sequence);
    if seq::trace_root(&pos_root, &seq_root) != witness.duty.trace_root {
        return Err("recurrent witness differs from committed trace");
    }
    for (&(position, leaf), capture) in draw.plan.captures.iter().zip(&witness.captures) {
        if capture.leaves.len() != 563
            || witness.positions.get(position as usize) != Some(&b3_root(&capture.leaves))
            || capture.leaves.get(leaf as usize) != Some(blake3::hash(&capture.bytes).as_bytes())
        {
            return Err("recurrent capture differs from committed leaf");
        }
    }
    let mut spans = Vec::new();
    for (span, capture) in draw.plan.spans.iter().zip(witness.spans) {
        spans.push(open_seq_span(span, capture, &witness.sequence)?);
    }
    let mut spans = spans.into_iter();
    let records = spans.next().ok_or("missing recurrent records")?;
    let start_rows = if draw.segment > 0 {
        spans.next().ok_or("missing recurrent start rows")?
    } else {
        SeqSpan::default()
    };
    let end_rows = if draw.end - draw.first == u64::from(draw.links.interval) {
        spans.next().ok_or("missing recurrent end rows")?
    } else {
        SeqSpan::default()
    };
    let mut weights = Vec::new();
    let ranks = [
        draw.links.conv_q,
        draw.links.conv_k,
        draw.links.conv_v,
        draw.links.dt,
        draw.links.a,
        draw.links.norm,
    ];
    for ((&(lo, hi), (first, chunks, proof)), rank) in
        draw.plan.weights.iter().zip(witness.weights).zip(ranks)
    {
        if first != lo || chunks.len() as u64 != (hi - lo + 1) * 32 || proof.len() > 64 {
            return Err("invalid recurrent weight witness");
        }
        let entry = entry_open(u64::from(rank)).ok_or("missing recurrent weight entry")?;
        weights.push((
            entry,
            ChunkRange {
                first_chunk: first,
                chunks,
                proof,
            },
        ));
    }

    let chunk = |index: usize, offset: u64| -> Option<LeafChunk> {
        let (_, leaf) = *draw.plan.captures.get(index)?;
        let capture = witness.captures.get(index)?;
        let chunk = 4 * offset / CHUNK;
        let start = chunk as usize * B3_CHUNK;
        let bytes = capture
            .bytes
            .get(start..capture.bytes.len().min(start + B3_CHUNK))?;
        if bytes.is_empty() {
            return None;
        }
        Some(LeafChunk {
            total_len: u32::try_from(capture.bytes.len()).ok()?,
            index: u32::try_from(chunk).ok()?,
            chunk: bytes.to_vec(),
            chunk_path: b3_chunks_proof(&capture.bytes, chunk, 1),
            leaf_path: b3_path(&capture.leaves, leaf as usize),
        })
    };
    let taps_len = draw.plan.captures.len() - 4;
    let mut taps = Vec::new();
    for (index, &(position, _)) in draw.plan.captures[..taps_len].iter().enumerate() {
        taps.push(RecurTap {
            pos_path: b3_path(&witness.positions, position as usize),
            q: chunk(index, draw.offsets[0]).ok_or("invalid recurrent query tap")?,
            k: chunk(index, draw.offsets[1]).ok_or("invalid recurrent key tap")?,
            v: chunk(index, draw.offsets[2]).ok_or("invalid recurrent value tap")?,
        });
    }
    let out = &witness.captures[taps_len + 3];
    let proof = RecurOpening {
        response_txid: witness.duty.response_id,
        pos_root,
        seq_root,
        layer: entry_open(draw.layer).ok_or("missing recurrent layer entry")?,
        out_entry: entry_open(u64::from(draw.projection))
            .ok_or("missing recurrent output entry")?,
        decay_entry: entry_open(u64::from(draw.links.decay))
            .ok_or("missing recurrent decay entry")?,
        weights,
        records,
        start_rows,
        end_rows,
        taps,
        beta: chunk(taps_len, draw.head).ok_or("invalid recurrent beta")?,
        decay: chunk(taps_len + 1, draw.head).ok_or("invalid recurrent decay")?,
        gate: chunk(taps_len + 2, draw.head * u64::from(draw.links.head_dim))
            .ok_or("invalid recurrent gate")?,
        out: LeafBytes {
            bytes: out.bytes.clone(),
            leaf_path: b3_path(&out.leaves, draw.plan.captures[taps_len + 3].1 as usize),
        },
    };
    let response = ResponseCtx {
        trace_root: witness.duty.trace_root,
        n_prompt: witness.duty.positions,
        n_pos: witness.duty.positions,
    };
    verify_recur_point(tier, ctx, &response, &witness.duty.seed, &proof)
        .map_err(|_| "official recurrent proof verification failed")?;
    let body = proof.encode();
    if body.len() + 33 > MAX_BODY_LEN {
        return Err("recurrent piece exceeds seeded envelope");
    }
    Ok(body)
}

pub fn run(
    manifest: &Path,
    build: bool,
    input: impl Read,
    output: impl Write,
) -> Result<(), &'static str> {
    const CAP: usize = 8 << 20;
    let mut bytes = Vec::new();
    input
        .take((CAP + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read recurrent duty")?;
    if bytes.len() > CAP {
        return Err("recurrent duty exceeds bound");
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
    let (duty, witness) = if build {
        let wire = bytes
            .strip_prefix(b"NXQB")
            .ok_or("invalid recurrent witness framing")?;
        let witness = Witness::try_from_slice(wire).map_err(|_| "invalid recurrent witness")?;
        (witness.duty.clone(), Some(witness))
    } else {
        let wire = bytes
            .strip_prefix(b"NXQP")
            .ok_or("invalid recurrent plan framing")?;
        (
            Duty::try_from_slice(wire).map_err(|_| "invalid recurrent duty")?,
            None,
        )
    };
    if duty.accepted_daa < H18_ACTIVATION_DAA || !(2..=32768).contains(&duty.positions) {
        return Err("recurrent duty is outside H18 or has invalid positions");
    }
    let rules =
        trace_rules(0, true, true, true, true, Lineup::H18).ok_or("Tier 0 rules unavailable")?;
    let ctx = rules.chain.as_ref().ok_or("missing chain context")?;
    let (entries, products) = manifest::read_file(raw).ok_or("invalid recurrent manifest")?;
    if products as u64 != rules.ctx.n_products || entries.len() as u64 != rules.ctx.n_entries {
        return Err("incorrect recurrent manifest geometry");
    }
    let roots = entries
        .iter()
        .map(|(_, encoded)| Entry::leaf(encoded))
        .collect::<Vec<_>>();
    if rt_range_proof(&roots, 0, 1).0 != rules.ctx.m_t {
        return Err("incorrect recurrent manifest root");
    }
    let draw = plan_duty(&duty, &rules.ctx, ctx, |rank| {
        entries.get(rank as usize).map(|(e, _)| e.clone())
    })
    .ok_or("unsupported Kev-4B recurrent draw")?;
    if let Some(witness) = witness {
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
            .map_err(|_| "cannot write recurrent opening");
    }
    output
        .write_all(b"NXQC")
        .and_then(|_| draw.plan.serialize(&mut output))
        .map_err(|_| "cannot write recurrent capture plan")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    #[ignore = "requires the official H18 Tier 0 manifest"]
    fn plans_all_recurrent_layers_and_checkpoint_boundaries() {
        let path = std::env::var_os("NEXUS_KEV_MANIFEST").expect("Kev manifest");
        let raw = super::super::decision::read_manifest(Path::new(&path)).unwrap();
        let rules = trace_rules(0, true, true, true, true, Lineup::H18).unwrap();
        let ctx = rules.chain.as_ref().unwrap();
        let (entries, _) = manifest::read_file(&raw).unwrap();
        let mut layers = BTreeSet::new();
        let mut segments = BTreeSet::new();
        for nonce in 0u32..256 {
            let duty = Duty {
                accepted_daa: H18_ACTIVATION_DAA,
                positions: 75,
                response_id: [1; 32],
                trace_root: [2; 32],
                seed: *blake3::hash(&nonce.to_le_bytes()).as_bytes(),
            };
            let draw = plan_duty(&duty, &rules.ctx, ctx, |rank| {
                entries.get(rank as usize).map(|(e, _)| e.clone())
            })
            .unwrap();
            layers.insert(draw.layer);
            segments.insert(draw.segment);
            assert_eq!(draw.plan.weights.len(), 6);
            assert_eq!(draw.plan.spans.len(), if draw.segment == 1 { 3 } else { 2 });
            assert!(draw
                .plan
                .spans
                .iter()
                .all(|span| span.leaf < 2304 && span.lo < span.hi && span.hi <= span.total));
            if layers.len() == 24 && segments.len() == 3 {
                let frame = [b"NXQP".as_slice(), &borsh::to_vec(&duty).unwrap()].concat();
                let mut output = Vec::new();
                run_bytes(&raw, false, &frame, &mut output).unwrap();
                let roundtrip =
                    Plan::try_from_slice(output.strip_prefix(b"NXQC").unwrap()).unwrap();
                assert_eq!(roundtrip.captures, draw.plan.captures);
                let witness = Witness {
                    duty,
                    positions: vec![],
                    sequence: vec![],
                    captures: vec![],
                    spans: vec![],
                    weights: vec![],
                };
                let invalid = [b"NXQB".as_slice(), &borsh::to_vec(&witness).unwrap()].concat();
                assert_eq!(
                    run_bytes(&raw, true, &invalid, Vec::new()),
                    Err("invalid recurrent witness geometry")
                );
                break;
            }
        }
        assert_eq!(layers.len(), 24);
        assert_eq!(segments.len(), 3);
    }
}
