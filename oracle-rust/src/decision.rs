//! Offline verification of the Kev-4B decision piece using the pinned node crate.

use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
};

use keryx_consensus_core::config::params::{trace_rules, Lineup, H18_ACTIVATION_DAA};
use keryx_verifiable_inference::{
    decision::{kev_segments, verify_decision_opening, DecisionRequest, Segment},
    opening::{DecisionOpening, MAX_BODY_LEN},
    seq,
    verify::ResponseCtx,
};

// NXKD, request acceptance DAA, response ID, seed, trace root, answer root, n_prompt, n_pos,
// then the canonical inner DecisionOpening.
const HEADER_LEN: usize = 4 + 8 + 4 * 32 + 2 * 4;

fn verify(bytes: &[u8]) -> Result<(), &'static str> {
    let (header, body) = bytes.split_at_checked(HEADER_LEN).ok_or("short capture")?;
    if &header[..4] != b"NXKD" || body.len() > MAX_BODY_LEN {
        return Err("invalid capture framing");
    }
    let accepted_daa = u64::from_le_bytes(header[4..12].try_into().unwrap());
    if accepted_daa < H18_ACTIVATION_DAA {
        return Err("decision is outside mainnet H18");
    }
    let response: [u8; 32] = header[12..44].try_into().unwrap();
    let seed: [u8; 32] = header[44..76].try_into().unwrap();
    let trace_root: [u8; 32] = header[76..108].try_into().unwrap();
    let answer_root: [u8; 32] = header[108..140].try_into().unwrap();
    let n_prompt = u32::from_le_bytes(header[140..144].try_into().unwrap());
    let n_pos = u32::from_le_bytes(header[144..148].try_into().unwrap());

    let opening = DecisionOpening::decode(body).ok_or("invalid decision opening")?;
    if opening.response_txid != response {
        return Err("incorrect response ID");
    }
    let (position_root, sequence_root) = opening.roots.ok_or("missing sequence roots")?;
    if seq::trace_root(&position_root, &sequence_root) != trace_root {
        return Err("incorrect trace root");
    }

    let rules =
        trace_rules(0, true, true, true, true, Lineup::H18).ok_or("Tier 0 rules unavailable")?;
    let chain = rules.chain.as_ref().ok_or("missing chain context")?;
    let decision = rules.decision.as_ref().ok_or("missing decision context")?;
    let response = ResponseCtx {
        trace_root: position_root,
        n_prompt,
        n_pos,
    };
    verify_decision_opening(
        &rules.ctx,
        chain,
        decision,
        &response,
        &seed,
        &answer_root,
        &opening,
    )
    .map_err(|_| "official decision proof verification failed")
}

pub fn verify_file(path: &Path) -> Result<(), &'static str> {
    let file = File::open(path).map_err(|_| "cannot open capture")?;
    let mut bytes = Vec::new();
    file.take((HEADER_LEN + MAX_BODY_LEN + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read capture")?;
    verify(&bytes)
}

// NXKS through the normal response commitment header, then the expected
// seed block and escrow identity from the node, followed by the signed opening.
pub(crate) fn verify_signed(bytes: &[u8]) -> Result<(), &'static str> {
    use keryx_consensus_core::{
        collateral::{trace_seed, verify_opening_signature},
        Hash,
    };
    use keryx_verifiable_inference::opening::{inner_body, seed_block, SignedPayload};

    if bytes.len() < HEADER_LEN + 64 || &bytes[..4] != b"NXKS" {
        return Err("invalid signed decision capture");
    }
    let (header, rest) = bytes.split_at(HEADER_LEN);
    let response: [u8; 32] = header[12..44].try_into().unwrap();
    let expected_block: [u8; 32] = rest[..32].try_into().unwrap();
    let expected_signer: [u8; 32] = rest[32..64].try_into().unwrap();
    let signed = SignedPayload::split(&rest[64..]).ok_or("malformed signed opening")?;
    if signed.escrow_pubkey != expected_signer {
        return Err("wrong escrow signer");
    }
    if seed_block(signed.body) != Some(expected_block) {
        return Err("wrong audit seed block");
    }
    if trace_seed(&Hash::from_bytes(expected_block), &response) != header[44..76] {
        return Err("wrong response-bound audit draw");
    }
    if !verify_opening_signature(&expected_signer, &signed.signature, signed.body) {
        return Err("invalid escrow signature");
    }
    let inner = inner_body(signed.body).ok_or("malformed seed envelope")?;
    let mut capture = Vec::with_capacity(HEADER_LEN + inner.len());
    capture.extend_from_slice(b"NXKD");
    capture.extend_from_slice(&header[4..]);
    capture.extend_from_slice(&inner);
    verify(&capture)
}

pub fn verify_signed_file(path: &Path) -> Result<(), &'static str> {
    use keryx_verifiable_inference::opening::MAX_PAYLOAD_LEN;
    let file = File::open(path).map_err(|_| "cannot open signed capture")?;
    let mut bytes = Vec::new();
    file.take((HEADER_LEN + 64 + MAX_PAYLOAD_LEN + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read signed capture")?;
    verify_signed(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_wrong_era_and_framing() {
        let mut bytes = vec![0; HEADER_LEN];
        assert_eq!(verify(&bytes), Err("invalid capture framing"));
        bytes[..4].copy_from_slice(b"NXKD");
        bytes[4..12].copy_from_slice(&(H18_ACTIVATION_DAA - 1).to_le_bytes());
        assert_eq!(verify(&bytes), Err("decision is outside mainnet H18"));
        bytes[4..12].copy_from_slice(&H18_ACTIVATION_DAA.to_le_bytes());
        assert_eq!(verify(&bytes), Err("invalid decision opening"));
    }

    #[test]
    fn binds_opening_to_response_and_sequence_root() {
        let mut bytes = vec![0; HEADER_LEN];
        bytes[..4].copy_from_slice(b"NXKD");
        bytes[4..12].copy_from_slice(&H18_ACTIVATION_DAA.to_le_bytes());
        let mut opening = DecisionOpening {
            response_txid: [42; 32],
            ..Default::default()
        };
        bytes.extend(opening.encode());
        assert_eq!(verify(&bytes), Err("incorrect response ID"));
        bytes[12..44].copy_from_slice(&opening.response_txid);
        assert_eq!(verify(&bytes), Err("missing sequence roots"));
        opening.roots = Some(([1; 32], [2; 32]));
        bytes.truncate(HEADER_LEN);
        bytes.extend(opening.encode());
        assert_eq!(verify(&bytes), Err("incorrect trace root"));
        bytes[76..108].copy_from_slice(&seq::trace_root(&[1; 32], &[2; 32]));
        assert_eq!(
            verify(&bytes),
            Err("official decision proof verification failed")
        );
    }
}

// Request plaintext is transmitted on a private pipe, never in argv or a file.
const REQUEST_CAP: usize = 1 << 20;
const PLAN_CAP: usize = REQUEST_CAP + 16 * 1024;

pub(crate) fn plan(request_id: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
    if request_id.len() != 32 || plaintext.len() > REQUEST_CAP {
        return Err("invalid request bounds");
    }
    let request = DecisionRequest::decode(plaintext).ok_or("malformed decision request")?;
    let rules =
        trace_rules(0, true, true, true, true, Lineup::H18).ok_or("Tier 0 rules unavailable")?;
    let prefix = rules.prefix.ok_or("Kev-4B prefix unavailable")?;

    // NXKP, option count, followed by (kind, u32 byte length, bytes) until EOF.
    let mut out = Vec::from(*b"NXKP");
    out.push(
        request
            .options
            .len()
            .try_into()
            .map_err(|_| "invalid option count")?,
    );
    let mut emit = |kind: u8, data: &[u8]| {
        out.push(kind);
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
    };
    for part in kev_segments(&request) {
        match part {
            Segment::Text(s) => emit(0, s.as_bytes()),
            Segment::Special(s) => emit(1, s.as_bytes()),
            Segment::Prefix => {
                let mut bytes = [0; 128];
                for (id, word) in request_id.iter().zip(bytes.chunks_exact_mut(4)) {
                    word.copy_from_slice(&prefix.table[usize::from(*id)].to_le_bytes());
                }
                emit(2, &bytes);
            }
        }
    }
    if out.len() > PLAN_CAP {
        return Err("decision plan exceeds size limit");
    }
    Ok(out)
}

pub fn render(mut input: impl Read, mut output: impl Write) -> Result<(), &'static str> {
    let mut request_id = [0; 32];
    input
        .read_exact(&mut request_id)
        .map_err(|_| "missing request ID")?;
    let mut plaintext = Vec::new();
    input
        .take((REQUEST_CAP + 1) as u64)
        .read_to_end(&mut plaintext)
        .map_err(|_| "cannot read decision request")?;
    let out = plan(&request_id, &plaintext)?;
    output
        .write_all(&out)
        .map_err(|_| "cannot write decision plan")
}

#[cfg(test)]
mod plan_tests {
    use super::*;
    use keryx_verifiable_inference::decision::{DecisionOption, QuestionType, KEV_STATE};

    #[test]
    fn decision_plan_binds_prefix_to_request_id() {
        let request = DecisionRequest {
            kind: QuestionType::Choice,
            state: "<|box_end|>".into(),
            instructions: "Choose an option".into(),
            options: vec![DecisionOption {
                key: "a".into(),
                description: "Alpha".into(),
            }],
        }
        .encode();
        let a = plan(&[0; 32], &request).unwrap();
        let b = plan(&[255; 32], &request).unwrap();
        assert_eq!(&a[..6], b"NXKP\x01\x01");
        assert_eq!(&a[10..10 + KEV_STATE.len()], KEV_STATE.as_bytes());
        let next = 10 + KEV_STATE.len();
        assert_eq!(&a[next..next + 5], &[2, 128, 0, 0, 0]);
        assert_ne!(&a[next + 5..next + 133], &b[next + 5..next + 133]);
        assert_eq!(&a[next + 133..], &b[next + 133..]);
        assert!(plan(&[0; 32], &request[..request.len() - 1]).is_err());
    }
}

pub(crate) fn read_manifest(path: &Path) -> Result<Vec<u8>, &'static str> {
    let file = File::open(path).map_err(|_| "cannot open Kev-4B manifest")?;
    let mut raw = Vec::new();
    file.take((REQUEST_CAP + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| "cannot read Kev-4B manifest")?;
    if raw.len() > REQUEST_CAP {
        return Err("Kev-4B manifest exceeds size limit");
    }
    Ok(raw)
}

pub fn manifest_plan(path: &Path) -> Result<Vec<u8>, &'static str> {
    manifest_plan_bytes(&read_manifest(path)?)
}

pub(crate) fn manifest_plan_bytes(raw: &[u8]) -> Result<Vec<u8>, &'static str> {
    if raw.is_empty() || raw.len() > REQUEST_CAP {
        return Err("invalid Kev-4B manifest size");
    }
    use keryx_verifiable_inference::{
        chain,
        manifest::{self, Chain, Entry},
        merkle::rt_range_proof,
    };

    let rules =
        trace_rules(0, true, true, true, true, Lineup::H18).ok_or("Tier 0 rules unavailable")?;
    let ctx = rules.chain.as_ref().ok_or("missing chain context")?;
    let (entries, products) = manifest::read_file(raw).ok_or("invalid Kev-4B manifest")?;
    if products as u64 != rules.ctx.n_products || entries.len() as u64 != rules.ctx.n_entries {
        return Err("incorrect Kev-4B manifest geometry");
    }
    let roots: Vec<_> = entries
        .iter()
        .map(|(_, encoded)| Entry::leaf(encoded))
        .collect();
    if rt_range_proof(&roots, 0, 1).0 != rules.ctx.m_t {
        return Err("incorrect Kev-4B manifest root");
    }

    let mut layers = Vec::new();
    let mut interval = None;
    for (entry, _) in &entries {
        let Chain::Layer(layer) = entry.chain else {
            continue;
        };
        if let Some(attn) = layer.attn {
            if attn.mla_rank != 0 || layer.comp.is_some() {
                return Err("unexpected compressed attention in Kev-4B manifest");
            }
            layers.push([layer.layer, 1, attn.slot, attn.n_head_kv, attn.head_dim]);
        } else if let Some(recur) = layer.recur {
            if interval
                .replace(recur.interval)
                .is_some_and(|last| last != recur.interval)
            {
                return Err("inconsistent Kev-4B recurrent checkpoint interval");
            }
            let kind = if manifest::per_key_decay(recur.kind) {
                4
            } else {
                3
            };
            layers.push([
                layer.layer,
                kind,
                recur.slot,
                recur.n_v_heads,
                recur.head_dim,
            ]);
        }
    }
    if layers.len() != (ctx.n_attn + ctx.n_recur) as usize {
        return Err("incorrect Kev-4B sequence layer count");
    }
    let interval = interval
        .filter(|n| *n > 0)
        .ok_or("missing Kev-4B recurrent interval")?;
    let position_leaves = u32::try_from(chain::shape(&rules.ctx, ctx, 0).n_leaves)
        .map_err(|_| "position leaf count exceeds ABI limit")?;

    // NXKM, position-leaf count, attention/recurrent layer counts, sequence
    // head limit, checkpoint interval, then one five-word row per layer.
    let mut out = Vec::from(*b"NXKM");
    for word in [
        position_leaves,
        ctx.n_attn,
        ctx.n_recur,
        ctx.seq_heads,
        interval,
    ] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    for word in layers.iter().flatten() {
        out.extend_from_slice(&word.to_le_bytes());
    }
    // The engine leaves these known slots unwritten. Match the official
    // TraceRecord normalization for the dense, non-trimmed Kev attention path.
    if ctx.trim_last || ctx.n_used != 0 {
        return Err("unsupported Kev-4B normalization context");
    }
    let product_entries = &entries[..products as usize];
    let paired: Vec<_> = product_entries
        .iter()
        .enumerate()
        .filter(|(_, (entry, _))| entry.glu_form == manifest::FORM_PAIR_UP)
        .map(|(rank, _)| (2 * rank + 1) as u32)
        .collect();
    let final_only: Vec<_> = product_entries
        .iter()
        .enumerate()
        .filter(|(_, (entry, _))| entry.role == manifest::ROLE_OUTPUT)
        .flat_map(|(rank, _)| [(2 * rank) as u32, (2 * rank + 1) as u32])
        .collect();
    for slots in [paired, final_only] {
        out.extend_from_slice(&(slots.len() as u32).to_le_bytes());
        for slot in slots {
            out.extend_from_slice(&slot.to_le_bytes());
        }
    }
    Ok(out)
}

#[derive(borsh::BorshDeserialize, borsh::BorshSerialize)]
struct PositionWitness {
    position: u32,
    ubatch: u32,
    leaves: Vec<[u8; 32]>,
    row: Vec<u8>,
}

#[derive(borsh::BorshDeserialize, borsh::BorshSerialize)]
struct OpeningInput {
    accepted_daa: u64,
    response_id: [u8; 32],
    seed: [u8; 32],
    trace_root: [u8; 32],
    answer_root: [u8; 32],
    sequence_root: [u8; 32],
    pos_roots: Vec<[u8; 32]>,
    answer: Vec<u8>,
    marker: PositionWitness,
    pointer: PositionWitness,
}

pub fn build_opening(
    manifest_path: &Path,
    input: impl Read,
    mut output: impl Write,
) -> Result<(), &'static str> {
    use borsh::BorshDeserialize;
    let mut frame = Vec::new();
    input
        .take(2 * REQUEST_CAP as u64 + 1)
        .read_to_end(&mut frame)
        .map_err(|_| "cannot read Kev-4B opening input")?;
    if frame.len() > 2 * REQUEST_CAP || !frame.starts_with(b"NXKO") {
        return Err("invalid Kev-4B opening frame");
    }
    let data = OpeningInput::try_from_slice(&frame[4..]).map_err(|_| "malformed opening input")?;
    build_opening_bytes(&read_manifest(manifest_path)?, data, &mut output)
}

fn build_opening_bytes(
    manifest: &[u8],
    data: OpeningInput,
    mut output: impl Write,
) -> Result<(), &'static str> {
    use keryx_verifiable_inference::{
        chain,
        decision::{DecisionAnswer, DECISION_POINT},
        draw,
        manifest::{self, Entry},
        merkle::{b3_chunks_proof, b3_path, b3_root, rt_range_proof, B3_CHUNK},
        opening::{DecisionLeaf, EntryOpening, LeafChunk},
    };

    if data.accepted_daa < H18_ACTIVATION_DAA || !(2..=32768).contains(&data.pos_roots.len()) {
        return Err("invalid Kev-4B decision era or position count");
    }
    let answer = DecisionAnswer::decode(&data.answer).ok_or("malformed answer")?;
    if DecisionAnswer::commitment(&data.answer) != data.answer_root {
        return Err("answer differs from its commitment");
    }
    let chosen =
        (draw::point(&data.seed, DECISION_POINT)[0] % answer.positions.len() as u64) as usize;
    let pointer = data.pos_roots.len() - 1;
    if data.marker.position != answer.positions[chosen]
        || data.marker.position as usize >= pointer
        || data.pointer.position as usize != pointer
    {
        return Err("incorrect drawn positions");
    }
    let position_root = b3_root(&data.pos_roots);
    if seq::trace_root(&position_root, &data.sequence_root) != data.trace_root {
        return Err("capture differs from its committed trace root");
    }

    let rules =
        trace_rules(0, true, true, true, true, Lineup::H18).ok_or("Tier 0 rules unavailable")?;
    let ctx = rules.chain.as_ref().ok_or("missing chain context")?;
    let decision = rules.decision.as_ref().ok_or("missing decision context")?;
    let shape = chain::shape(&rules.ctx, ctx, decision.pointer_tok);
    let head_index = decision.head_rank as usize;
    let output_leaf = head_index * 2 + 1;
    let make_leaf = |w: &PositionWitness, index: usize| {
        if w.leaves.len() != shape.n_leaves as usize
            || w.row.len() != 2 * B3_CHUNK
            || *blake3::hash(&w.row).as_bytes() != w.leaves[output_leaf]
            || b3_root(&w.leaves) != data.pos_roots[w.position as usize]
        {
            return Err("head row or position differs from its committed trace");
        }
        let marker_token = if index == 1 {
            decision.marker_tok
        } else {
            decision.pointer_tok
        };
        let expected_meta = blake3::hash(&chain::meta(w.position, w.ubatch, marker_token));
        if expected_meta.as_bytes() != &w.leaves[shape.meta_index as usize] {
            return Err("engine metadata does not bind the Kev marker or pointer position");
        }
        let start = index * B3_CHUNK;
        Ok(DecisionLeaf {
            n_ubatch: w.ubatch,
            pos_path: b3_path(&data.pos_roots, w.position as usize),
            meta_path: b3_path(&w.leaves, shape.meta_index as usize),
            y: LeafChunk {
                total_len: w.row.len() as u32,
                index: index as u32,
                chunk: w.row[start..start + B3_CHUNK].to_vec(),
                chunk_path: b3_chunks_proof(&w.row, index as u64, 1),
                leaf_path: b3_path(&w.leaves, output_leaf),
            },
        })
    };

    let (entries, products) = manifest::read_file(manifest).ok_or("invalid Kev-4B manifest")?;
    if products as u64 != rules.ctx.n_products || entries.len() as u64 != rules.ctx.n_entries {
        return Err("incorrect Kev-4B manifest geometry");
    }
    let leaves: Vec<_> = entries
        .iter()
        .map(|(_, encoded)| Entry::leaf(encoded))
        .collect();
    let (root, path) = rt_range_proof(&leaves, head_index as u64, 1);
    if root != rules.ctx.m_t {
        return Err("incorrect Kev-4B manifest root");
    }
    let marker = make_leaf(&data.marker, 1)?;
    let pointer_leaf = make_leaf(&data.pointer, 0)?;
    let opening = DecisionOpening {
        response_txid: data.response_id,
        roots: Some((position_root, data.sequence_root)),
        head: EntryOpening {
            index: decision.head_rank,
            bytes: entries[head_index].1.clone(),
            path,
        },
        answer: data.answer,
        marker,
        pointer: pointer_leaf,
    };
    let response = ResponseCtx {
        trace_root: position_root,
        n_prompt: data.pos_roots.len() as u32,
        n_pos: data.pos_roots.len() as u32,
    };
    verify_decision_opening(
        &rules.ctx,
        ctx,
        decision,
        &response,
        &data.seed,
        &data.answer_root,
        &opening,
    )
    .map_err(|_| "constructed decision opening failed official verification")?;
    let body = opening.encode();
    if body.len() > MAX_BODY_LEN {
        return Err("decision opening exceeds protocol body limit");
    }
    output
        .write_all(&body)
        .map_err(|_| "cannot write decision opening")
}

#[cfg(test)]
mod opening_tests {
    use super::*;
    use keryx_verifiable_inference::{
        chain, decision::DecisionAnswer, merkle::b3_root, verify::expected_ubatch,
    };

    #[test]
    #[ignore = "requires the official H18 Tier 0 attention manifest"]
    fn builds_a_verifiable_opening_for_a_synthetic_committed_trace() {
        let path = std::env::var_os("NEXUS_KEV_MANIFEST").expect("NEXUS_KEV_MANIFEST");
        let path = Path::new(&path);
        let rules = trace_rules(0, true, true, true, true, Lineup::H18).unwrap();
        let decision = rules.decision.unwrap();
        let ctx = rules.chain.unwrap();
        let make_witness = |t, token, column| {
            let shape = chain::shape(&rules.ctx, &ctx, token);
            let mut row = vec![0; 2048];
            row[column..column + 4].copy_from_slice(&4.0f32.to_le_bytes());
            let mut leaves = vec![[0; 32]; shape.n_leaves as usize];
            leaves[(2 * decision.head_rank + 1) as usize] = *blake3::hash(&row).as_bytes();
            let ubatch = expected_ubatch(u64::from(t), 2);
            leaves[shape.meta_index as usize] =
                *blake3::hash(&chain::meta(t, ubatch, token)).as_bytes();
            PositionWitness {
                position: t,
                leaves,
                row,
                ubatch,
            }
        };
        let marker = make_witness(0, decision.marker_tok, 1024);
        let pointer = make_witness(1, decision.pointer_tok, 0);
        let pos_roots = vec![b3_root(&marker.leaves), b3_root(&pointer.leaves)];
        let sequence_root = [71; 32];
        let trace_root = seq::trace_root(&b3_root(&pos_roots), &sequence_root);
        let answer = DecisionAnswer {
            positions: vec![0],
            scores: vec![1.0],
        }
        .encode();
        let mut data = OpeningInput {
            accepted_daa: H18_ACTIVATION_DAA,
            response_id: [72; 32],
            seed: keryx_consensus_core::collateral::trace_seed(
                &keryx_consensus_core::Hash::from_bytes([73; 32]),
                &[72; 32],
            ),
            trace_root,
            sequence_root,
            answer_root: DecisionAnswer::commitment(&answer),
            pos_roots,
            answer,
            marker,
            pointer,
        };
        let encode = |input: &OpeningInput| {
            let mut frame = b"NXKO".to_vec();
            frame.extend(borsh::to_vec(input).unwrap());
            frame
        };
        let mut body = Vec::new();
        build_opening(path, encode(&data).as_slice(), &mut body).unwrap();
        let mut capture = b"NXKD".to_vec();
        capture.extend_from_slice(&data.accepted_daa.to_le_bytes());
        capture.extend_from_slice(&data.response_id);
        capture.extend_from_slice(&data.seed);
        capture.extend_from_slice(&data.trace_root);
        capture.extend_from_slice(&data.answer_root);
        capture.extend_from_slice(&2u32.to_le_bytes());
        capture.extend_from_slice(&2u32.to_le_bytes());
        capture.extend_from_slice(&body);
        assert_eq!(verify(&capture), Ok(()));
        let manifest = read_manifest(path).unwrap();
        let sequence = vec![[71u8; 32]; 2304];
        let pool_root = seq::trace_root(&b3_root(&data.pos_roots), &b3_root(&sequence));
        let mut pool = b"NXKB".to_vec();
        pool.extend_from_slice(&data.accepted_daa.to_le_bytes());
        pool.extend_from_slice(&data.response_id);
        pool.extend_from_slice(&data.seed);
        pool.extend_from_slice(&pool_root);
        pool.extend_from_slice(&data.answer_root);
        pool.extend_from_slice(&2u32.to_le_bytes());
        pool.extend_from_slice(&(data.answer.len() as u32).to_le_bytes());
        pool.extend_from_slice(&data.answer);
        for position in [&data.marker, &data.pointer] {
            pool.extend_from_slice(&position.ubatch.to_le_bytes());
        }
        for position in [&data.marker, &data.pointer] {
            pool.extend(position.leaves.iter().flatten());
        }
        pool.extend(sequence.iter().flatten());
        pool.extend_from_slice(&data.marker.row);
        pool.extend_from_slice(&data.pointer.row);
        let mut unsigned = Vec::new();
        assert_eq!(build_pool_opening(&manifest, &pool, &mut unsigned), Ok(()));
        assert_eq!(&unsigned[..33], &[&[9], data.response_id.as_slice()].concat());
        pool[76] ^= 1;
        assert_eq!(
            build_pool_opening(&manifest, &pool, Vec::new()),
            Err("pool decision capture commitment mismatch")
        );
        let ctx = secp256k1::Secp256k1::new();
        let secret = secp256k1::SecretKey::from_slice(&[42; 32]).unwrap();
        let key = secp256k1::Keypair::from_secret_key(&ctx, &secret);
        let signer = secp256k1::XOnlyPublicKey::from_keypair(&key).0.serialize();
        let seeded = keryx_verifiable_inference::opening::seeded(&body, &[73; 32]).unwrap();
        let msg = secp256k1::Message::from_digest(
            keryx_consensus_core::collateral::opening_signature_message(&seeded),
        );
        let sig = ctx.sign_schnorr_no_aux_rand(&msg, &key);
        let mut signed = b"NXKS".to_vec();
        signed.extend_from_slice(&capture[4..HEADER_LEN]);
        signed.extend_from_slice(&[73; 32]);
        signed.extend_from_slice(&signer);
        signed.extend_from_slice(&seeded);
        signed.extend_from_slice(&signer);
        signed.extend_from_slice(sig.as_ref());
        assert_eq!(verify_signed(&signed), Ok(()));
        signed[HEADER_LEN] ^= 1;
        assert_eq!(verify_signed(&signed), Err("wrong audit seed block"));
        signed[HEADER_LEN] ^= 1;
        *signed.last_mut().unwrap() ^= 1;
        assert_eq!(verify_signed(&signed), Err("invalid escrow signature"));
        data.marker.row[1024] = 1;
        assert_eq!(
            build_opening(path, encode(&data).as_slice(), Vec::new()),
            Err("head row or position differs from its committed trace")
        );
    }
}

/// Builds and independently verifies an audit from the no-submit GPU fixture.
/// The fixed response and seed are only used by this offline integration test.
pub fn verify_gpu_fixture(manifest: &Path, path: &Path) -> Result<(), &'static str> {
    use keryx_verifiable_inference::decision::DecisionAnswer;
    let file = File::open(path).map_err(|_| "cannot open Kev GPU fixture")?;
    let mut raw = Vec::new();
    file.take((40 * REQUEST_CAP + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| "cannot read Kev GPU fixture")?;
    let mut rest = raw
        .strip_prefix(b"NXKG")
        .ok_or("invalid Kev GPU fixture magic")?;
    let take = |data: &mut &[u8], n| {
        let (part, remaining) = data.split_at_checked(n).ok_or("truncated GPU fixture")?;
        *data = remaining;
        Ok::<Vec<u8>, &'static str>(part.to_vec())
    };
    let take_word =
        |data: &mut &[u8]| take(data, 4).map(|w| u32::from_le_bytes(w.try_into().unwrap()));
    let n = take_word(&mut rest)? as usize;
    let answer_len = take_word(&mut rest)? as usize;
    if !(2..=2048).contains(&n) || !(13..=2045).contains(&answer_len) {
        return Err("invalid Kev GPU fixture geometry");
    }
    let answer = take(&mut rest, answer_len)?;
    let parsed = DecisionAnswer::decode(&answer).ok_or("invalid fixture answer")?;
    let batches = take(&mut rest, n * 4)?;
    let leaves = take(&mut rest, n * 563 * 32)?;
    let sequence = take(&mut rest, 2304 * 32)?;
    let rows = take(&mut rest, (parsed.positions.len() + 1) * 2048)?;
    if !rest.is_empty() {
        return Err("trailing bytes in Kev GPU fixture");
    }
    let input = opening_from_rows(
        H18_ACTIVATION_DAA,
        [72; 32],
        [73; 32],
        answer,
        &batches,
        &leaves,
        &sequence,
        &rows,
    )?;
    compile_rows_opening(manifest, &input, Vec::new())
}

fn opening_from_rows(
    accepted_daa: u64,
    response_id: [u8; 32],
    seed: [u8; 32],
    answer: Vec<u8>,
    batches: &[u8],
    leaves: &[u8],
    sequence: &[u8],
    rows: &[u8],
) -> Result<OpeningInput, &'static str> {
    use keryx_verifiable_inference::{
        decision::{DecisionAnswer, DECISION_POINT},
        draw,
        merkle::b3_root,
    };
    let n = batches.len() / 4;
    let parsed = DecisionAnswer::decode(&answer).ok_or("invalid replay answer")?;
    if n < 2
        || batches.len() != n * 4
        || leaves.len() != n * 563 * 32
        || sequence.len() != 2304 * 32
        || parsed.positions.is_empty()
        || rows.len() != (parsed.positions.len() + 1) * 2048
    {
        return Err("invalid replay geometry");
    }
    let hash_list = |data: &[u8]| -> Vec<[u8; 32]> {
        data.chunks_exact(32)
            .map(|h| h.try_into().unwrap())
            .collect()
    };
    let pos_roots = leaves
        .chunks_exact(563 * 32)
        .map(|p| b3_root(&hash_list(p)))
        .collect::<Vec<_>>();
    let sequence_root = b3_root(&hash_list(&sequence));
    let trace_root = seq::trace_root(&b3_root(&pos_roots), &sequence_root);
    let selected = (draw::point(&seed, DECISION_POINT)[0] % parsed.positions.len() as u64) as usize;
    let witness = |position: usize, row: usize| {
        if position >= n {
            return Err("Kev fixture position is outside trace");
        }
        let start = position * 563 * 32;
        Ok(PositionWitness {
            position: position as u32,
            ubatch: u32::from_le_bytes(batches[position * 4..position * 4 + 4].try_into().unwrap()),
            leaves: hash_list(&leaves[start..start + 563 * 32]),
            row: rows[row * 2048..row * 2048 + 2048].to_vec(),
        })
    };
    Ok(OpeningInput {
        accepted_daa,
        response_id,
        seed,
        trace_root,
        answer_root: DecisionAnswer::commitment(&answer),
        sequence_root,
        pos_roots,
        answer,
        marker: witness(parsed.positions[selected] as usize, selected)?,
        pointer: witness(n - 1, parsed.positions.len())?,
    })
}

fn compile_rows_opening(
    manifest: &Path,
    data: &OpeningInput,
    mut output: impl Write,
) -> Result<(), &'static str> {
    let n = u32::try_from(data.pos_roots.len()).map_err(|_| "too many positions")?;
    let mut frame = b"NXKO".to_vec();
    frame.extend(borsh::to_vec(data).map_err(|_| "cannot prepare Kev fixture opening")?);
    let mut body = Vec::new();
    build_opening(manifest, frame.as_slice(), &mut body)?;
    let mut capture = b"NXKD".to_vec();
    capture.extend_from_slice(&data.accepted_daa.to_le_bytes());
    capture.extend_from_slice(&data.response_id);
    capture.extend_from_slice(&data.seed);
    capture.extend_from_slice(&data.trace_root);
    capture.extend_from_slice(&data.answer_root);
    capture.extend_from_slice(&n.to_le_bytes());
    capture.extend_from_slice(&n.to_le_bytes());
    capture.extend_from_slice(&body);
    verify(&capture)?;
    output
        .write_all(&body)
        .map_err(|_| "cannot write decision opening")
}

/// Build and verify an unsigned pool decision against the retained commitment.
pub(crate) fn build_pool_opening(
    manifest: &[u8],
    frame: &[u8],
    output: impl Write,
) -> Result<(), &'static str> {
    use keryx_verifiable_inference::decision::DecisionAnswer;

    fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8], &'static str> {
        let (part, remaining) = input.split_at_checked(n).ok_or("truncated pool decision capture")?;
        *input = remaining;
        Ok(part)
    }
    let mut input = frame.strip_prefix(b"NXKB").ok_or("invalid pool decision frame")?;
    let daa = u64::from_le_bytes(take(&mut input, 8)?.try_into().unwrap());
    let response = take(&mut input, 32)?.try_into().unwrap();
    let seed = take(&mut input, 32)?.try_into().unwrap();
    let trace_root = take(&mut input, 32)?;
    let answer_root = take(&mut input, 32)?;
    let n = u32::from_le_bytes(take(&mut input, 4)?.try_into().unwrap()) as usize;
    let answer_len = u32::from_le_bytes(take(&mut input, 4)?.try_into().unwrap()) as usize;
    if !(2..=2048).contains(&n) || !(13..=2045).contains(&answer_len) {
        return Err("invalid pool decision geometry");
    }
    let answer = take(&mut input, answer_len)?.to_vec();
    let parsed = DecisionAnswer::decode(&answer).ok_or("invalid pool decision answer")?;
    let batches = take(&mut input, n * 4)?;
    let leaves = take(&mut input, n * 563 * 32)?;
    let sequence = take(&mut input, 2304 * 32)?;
    let rows = take(&mut input, (parsed.positions.len() + 1) * 2048)?;
    let data = opening_from_rows(daa, response, seed, answer, batches, leaves, sequence, rows)?;
    if !input.is_empty() || data.trace_root != trace_root || data.answer_root != answer_root {
        return Err("pool decision capture commitment mismatch");
    }
    build_opening_bytes(manifest, data, output)
}

/// Build an unsigned decision piece from the durable record and canonical node
/// audit context. The caller must take these context fields from the same duty.
pub fn build_replay_opening(
    manifest: &Path,
    input: impl Read,
    output: impl Write,
) -> Result<(), &'static str> {
    use keryx_consensus_core::{
        collateral::{trace_seed, verify_responder_signature},
        subnets::SUBNETWORK_ID_AI_RESPONSE,
        tx::Transaction,
        Hash,
    };
    const CAP: usize = 70 << 20;
    // NXKA + acceptance DAA + request hash + response ID + seed block + escrow key.
    let mut raw = Vec::new();
    input
        .take((CAP + 173) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| "cannot read replay opening input")?;
    let (context, stored) = raw.split_at_checked(140).ok_or("short replay context")?;
    if &context[..4] != b"NXKA" || stored.len() > CAP + 32 {
        return Err("invalid replay context");
    }
    let accepted_daa = u64::from_le_bytes(context[4..12].try_into().unwrap());
    if accepted_daa < H18_ACTIVATION_DAA {
        return Err("decision is outside mainnet H18");
    }
    let request: [u8; 32] = context[12..44].try_into().unwrap();
    let response_id: [u8; 32] = context[44..76].try_into().unwrap();
    let seed_block: [u8; 32] = context[76..108].try_into().unwrap();
    let escrow: [u8; 32] = context[108..140].try_into().unwrap();
    let (checksum, record) = stored.split_at_checked(32).ok_or("short replay checksum")?;
    let mut hash = blake3::Hasher::new();
    hash.update(&request).update(record);
    if hash.finalize().as_bytes() != checksum {
        return Err("replay checksum mismatch");
    }

    let (header, mut remaining) = record.split_at_checked(96).ok_or("short replay record")?;
    if &header[..4] != b"NXKR" {
        return Err("invalid replay record version");
    }
    let word = |at| u32::from_le_bytes(header[at..at + 4].try_into().unwrap()) as usize;
    let (n, signed_len, answer_len) = (word(84), word(88), word(92));
    if !(2..=32768).contains(&n)
        || !(1..=1 << 20).contains(&signed_len)
        || !(13..=2045).contains(&answer_len)
    {
        return Err("invalid replay record geometry");
    }
    fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8], &'static str> {
        let (part, remaining) = input.split_at_checked(n).ok_or("truncated replay record")?;
        *input = remaining;
        Ok(part)
    }
    let signed = take(&mut remaining, signed_len)?;
    let tx = Transaction::new(
        0,
        vec![],
        vec![],
        0,
        SUBNETWORK_ID_AI_RESPONSE,
        0,
        signed.to_vec(),
    );
    if tx.id().as_bytes() != response_id || tx.id().to_string().as_bytes() != &header[4..68] {
        return Err("wrong replay response ID");
    }
    let response =
        keryx_inference::AiResponsePayload::deserialize(signed).ok_or("invalid replay response")?;
    let trace = response
        .trace
        .as_ref()
        .ok_or("replay response has no commitment")?;
    let signer = response
        .responder
        .as_ref()
        .ok_or("unsigned replay response")?;
    if response.request_hash != request
        || response.response_length != 0
        || response.private_body.is_none()
        || signer.escrow_pubkey != escrow
        || !verify_responder_signature(&escrow, &signer.signature, &response.signed_bytes())
        || trace.n_pos as usize != n
        || trace.n_prompt != trace.n_pos
        || trace.stage != 2
    {
        return Err("replay response does not match the audit duty");
    }
    let answer = take(&mut remaining, answer_len)?.to_vec();
    take(&mut remaining, n * 4)?; // Prompt tokens are retained for other audit pieces.
    let batches = take(&mut remaining, n * 4)?;
    let leaves = take(&mut remaining, n * 563 * 32)?;
    let sequence = take(&mut remaining, 2304 * 32)?;
    let seed = trace_seed(&Hash::from_bytes(seed_block), &response_id);
    let opening = opening_from_rows(
        accepted_daa,
        response_id,
        seed,
        answer,
        batches,
        leaves,
        sequence,
        remaining,
    )?;
    if trace.trace_root != opening.trace_root || trace.tokens_root != Some(opening.answer_root) {
        return Err("replay trace differs from its signed commitment");
    }
    compile_rows_opening(manifest, &opening, output)
}

#[cfg(test)]
mod replay_tests {
    use super::*;
    use keryx_consensus_core::{
        collateral::{responder_signature_message, trace_seed},
        subnets::SUBNETWORK_ID_AI_RESPONSE,
        tx::Transaction,
        Hash,
    };
    use keryx_inference::{AiResponder, AiResponsePayload, TraceCommitment};
    use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

    #[test]
    #[ignore = "requires a Kev-4B GPU capture and the official H18 Tier 0 manifest"]
    fn replay_record_produces_verified_opening_for_gpu_capture() {
        let fixture = std::env::var_os("NEXUS_KEV_GPU_FIXTURE").expect("Kev GPU capture");
        let manifest = std::env::var_os("NEXUS_KEV_MANIFEST").expect("Kev manifest");
        let fixture = std::fs::read(fixture).unwrap();
        assert_eq!(&fixture[..4], b"NXKG");
        let n = u32::from_le_bytes(fixture[4..8].try_into().unwrap()) as usize;
        let answer_len = u32::from_le_bytes(fixture[8..12].try_into().unwrap()) as usize;
        let (answer, proof) = fixture[12..].split_at(answer_len);
        let (batches, proof) = proof.split_at(n * 4);
        let (leaves, proof) = proof.split_at(n * 563 * 32);
        let (sequence, rows) = proof.split_at(2304 * 32);
        let capture = opening_from_rows(
            H18_ACTIVATION_DAA,
            [0; 32],
            [0; 32],
            answer.to_vec(),
            batches,
            leaves,
            sequence,
            rows,
        )
        .unwrap();

        let request = [13; 32];
        let seed_block = [23; 32];
        let key = Keypair::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_slice(&[11; 32]).unwrap(),
        );
        let escrow = key.x_only_public_key().0.serialize();
        let trace = TraceCommitment {
            stage: 2,
            trace_root: capture.trace_root,
            n_prompt: n as u32,
            n_pos: n as u32,
            tokens_root: Some(capture.answer_root),
        };
        let mut response = AiResponsePayload::new(request, H18_ACTIVATION_DAA + 1000, [0; 34], 0)
            .with_private_body(vec![1, 2, 3])
            .with_trace(trace);
        let signature = Secp256k1::new().sign_schnorr_no_aux_rand(
            &Message::from_digest(responder_signature_message(&response.signed_bytes())),
            &key,
        );
        response.responder = Some(AiResponder {
            escrow_pubkey: escrow,
            signature: *signature.as_ref(),
        });
        let signed = response.serialize();
        let txid = Transaction::new(
            0,
            vec![],
            vec![],
            0,
            SUBNETWORK_ID_AI_RESPONSE,
            0,
            signed.clone(),
        )
        .id();
        let mut record = b"NXKR".to_vec();
        record.extend_from_slice(txid.to_string().as_bytes());
        record.extend_from_slice(&H18_ACTIVATION_DAA.to_le_bytes());
        record.extend_from_slice(&(H18_ACTIVATION_DAA + 500).to_le_bytes());
        record.extend_from_slice(&(n as u32).to_le_bytes());
        record.extend_from_slice(&(signed.len() as u32).to_le_bytes());
        record.extend_from_slice(&(answer_len as u32).to_le_bytes());
        record.extend_from_slice(&signed);
        record.extend_from_slice(answer);
        record.resize(record.len() + n * 4, 0);
        record.extend_from_slice(batches);
        record.extend_from_slice(leaves);
        record.extend_from_slice(sequence);
        record.extend_from_slice(rows);

        let mut frame = b"NXKA".to_vec();
        frame.extend_from_slice(&H18_ACTIVATION_DAA.to_le_bytes());
        frame.extend_from_slice(&request);
        frame.extend_from_slice(&txid.as_bytes());
        frame.extend_from_slice(&seed_block);
        frame.extend_from_slice(&escrow);
        let mut hash = blake3::Hasher::new();
        hash.update(&request).update(&record);
        frame.extend_from_slice(hash.finalize().as_bytes());
        frame.extend_from_slice(&record);

        let mut body = Vec::new();
        build_replay_opening(Path::new(&manifest), frame.as_slice(), &mut body).unwrap();
        let mut verification = b"NXKD".to_vec();
        verification.extend_from_slice(&H18_ACTIVATION_DAA.to_le_bytes());
        verification.extend_from_slice(&txid.as_bytes());
        verification
            .extend_from_slice(&trace_seed(&Hash::from_bytes(seed_block), &txid.as_bytes()));
        verification.extend_from_slice(&capture.trace_root);
        verification.extend_from_slice(&capture.answer_root);
        verification.extend_from_slice(&(n as u32).to_le_bytes());
        verification.extend_from_slice(&(n as u32).to_le_bytes());
        verification.extend_from_slice(&body);
        assert_eq!(verify(&verification), Ok(()));
        let seeded = keryx_verifiable_inference::opening::seeded(&body, &seed_block).unwrap();
        let signature = Secp256k1::new().sign_schnorr_no_aux_rand(
            &Message::from_digest(keryx_consensus_core::collateral::opening_signature_message(
                &seeded,
            )),
            &key,
        );
        let mut signed_capture = b"NXKS".to_vec();
        signed_capture.extend_from_slice(&verification[4..HEADER_LEN]);
        signed_capture.extend_from_slice(&seed_block);
        signed_capture.extend_from_slice(&escrow);
        signed_capture.extend_from_slice(&seeded);
        signed_capture.extend_from_slice(&escrow);
        signed_capture.extend_from_slice(signature.as_ref());
        assert_eq!(verify_signed(&signed_capture), Ok(()));
        if let Some(dir) = std::env::var_os("NEXUS_ORACLE_TEST_DIR") {
            let audit = Transaction::new(
                0,
                vec![],
                vec![],
                0,
                keryx_consensus_core::subnets::SUBNETWORK_ID_AI_OPENING,
                0,
                signed_capture[HEADER_LEN + 64..].to_vec(),
            );
            std::fs::write(
                Path::new(&dir).join("kev-signed-replay.txid"),
                audit.id().to_string(),
            )
            .unwrap();
            std::fs::write(
                Path::new(&dir).join("kev-signed-replay.nxks"),
                signed_capture,
            )
            .unwrap();
        }

        frame[44] ^= 1;
        assert_eq!(
            build_replay_opening(Path::new(&manifest), frame.as_slice(), Vec::new()),
            Err("wrong replay response ID")
        );
        frame[44] ^= 1;
        frame[108] ^= 1;
        assert_eq!(
            build_replay_opening(Path::new(&manifest), frame.as_slice(), Vec::new()),
            Err("replay response does not match the audit duty")
        );
        frame[108] ^= 1;
        *frame.last_mut().unwrap() ^= 1;
        assert_eq!(
            build_replay_opening(Path::new(&manifest), frame.as_slice(), Vec::new()),
            Err("replay checksum mismatch")
        );
    }
}
