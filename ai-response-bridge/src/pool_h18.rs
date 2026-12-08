use crate::{bytes, decode_private_prompt, h15_bridge};
use keryx_verifiable_inference::opening::{AttnOpening, MAX_BODY_LEN};
use serde::Deserialize;

const MAX_PROMPT: usize = 1 << 20;
const MAX_PIECE: usize = MAX_BODY_LEN - 33; // Space for the pool's seed wrapper.
const MAX_PIECES: usize = 9; // Two split draws, a prefix piece, and four other duties.
const MAX_BUNDLE: usize = 2 + MAX_PIECES * (4 + MAX_PIECE);
const BUNDLE: u8 = 0xb0;

#[derive(Deserialize)]
struct Request {
    method: String,
    params: (
        String,
        String,
        String,
        String,
        String,
        u32,
        String,
        Extension,
    ),
}

#[derive(Deserialize)]
struct Extension {
    trace: Trace,
}

#[derive(Deserialize)]
struct Trace {
    tier: u8,
    #[serde(default, deserialize_with = "present_length")]
    prompt_len: Option<u32>,
    #[serde(default = "yes")]
    chain: bool,
    #[serde(default = "yes")]
    attention: bool,
    upload: Option<String>,
}

fn present_length<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    u32::deserialize(d).map(Some)
}

fn yes() -> bool {
    true
}

fn decode_request(wire: &[u8]) -> Option<(Vec<u8>, u32)> {
    let Request {
        method,
        params: (task, txid, request, model, encoded, tokens, reward, ext),
    } = serde_json::from_slice(wire).ok()?;
    if method != "mining.ai_request"
        || !task.eq_ignore_ascii_case(&request)
        || tokens != 0
        || [task, txid, request, model]
            .iter()
            .any(|s| s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()))
        || reward.parse::<u64>().is_err()
        || encoded.len() > MAX_PROMPT.div_ceil(3) * 4
        || ext.trace.tier != 0
        || !ext.trace.chain
        || !ext.trace.attention
        || ext
            .trace
            .upload
            .is_some_and(|url| !url.starts_with("https://") && !url.starts_with("http://"))
    {
        return None;
    }
    let raw = base64::decode(&encoded).ok()?;
    if raw.len() > MAX_PROMPT || base64::encode(&raw) != encoded {
        return None;
    }
    let limit = keryx_inference::MAX_AI_REQUEST_PRIVATE_PAYLOAD_LEN as u32;
    Some((
        decode_private_prompt(&raw),
        ext.trace.prompt_len.unwrap_or(raw.len() as u32).min(limit),
    ))
}

/// Decode an H18 pool request while retaining the original opened prompt length.
/// # Safety
/// All spans must be valid and disjoint. Free the returned buffer with nexus_h15_buffer_free.
#[no_mangle]
pub unsafe extern "C" fn nexus_ai_pool_kev_prompt(
    wire: *const u8,
    wire_len: usize,
    prompt_len: *mut u32,
    out: *mut h15_bridge::Buffer,
) -> i32 {
    h15_bridge::guard(|| {
        if wire_len > 2 << 20 || prompt_len.is_null() {
            return Err("invalid H18 request bounds".into());
        }
        let (prompt, length) =
            decode_request(unsafe { bytes(wire, wire_len) }.map_err(|_| "invalid request span")?)
                .ok_or("invalid H18 pool request")?;
        unsafe { h15_bridge::output_bounded(prompt, out, MAX_PROMPT)? };
        unsafe { *prompt_len = length };
        Ok(())
    })
}

/// Check the JSON types of an H18 opening before dispatching replay.
/// # Safety
/// The input must cover wire_len readable bytes.
#[no_mangle]
pub unsafe extern "C" fn nexus_ai_pool_kev_check_opening(wire: *const u8, wire_len: usize) -> i32 {
    use serde_json::Value;
    h15_bridge::guard(|| {
        if wire_len > 2 << 20 {
            return Err("invalid H18 opening frame bounds".into());
        }
        let wire = unsafe { bytes(wire, wire_len) }.map_err(|_| "invalid opening span")?;
        let frame: Value = serde_json::from_slice(wire).map_err(|_| "invalid opening JSON")?;
        let params = frame["params"].as_array().ok_or("invalid opening params")?;
        if let Some(path) = params.get(3).filter(|v| !v.is_null()) {
            let path = path.as_array().ok_or("attention path must be an array")?;
            if !path.iter().all(|index| index.as_u64().is_some()) {
                return Err("attention path must contain unsigned integers".into());
            }
        }
        if let Some(url) = params.get(5).and_then(Value::as_str) {
            if !url.is_empty() && !url.starts_with("https://") && !url.starts_with("http://") {
                return Err("record url must be http(s)".into());
            }
        }
        Ok(())
    })
}

/// Commit the finalized ABI16 leaves and check that each metadata leaf binds
/// the position, batch and token carried in custody.
/// # Safety
/// All pointers cover their declared, disjoint spans. The output covers 73 bytes.
#[no_mangle]
pub unsafe extern "C" fn nexus_ai_pool_kev_commit(
    positions: u32,
    prompt_len: u32,
    tokens: *const i32,
    ubatch: *const u32,
    leaves: *const u8,
    leaves_len: usize,
    sequence: *const u8,
    sequence_len: usize,
    answer: *const u8,
    answer_len: usize,
    out: *mut u8,
) -> i32 {
    h15_bridge::guard(|| {
        use keryx_verifiable_inference::{chain::meta, shape::min_prompt_positions};
        const STRIDE: usize = 563 * 32;
        let n = positions as usize;
        if !(2..=32768).contains(&positions)
            || positions < min_prompt_positions(prompt_len)
            || leaves_len != n * STRIDE
        {
            return Err("invalid Kev-4B capture size".into());
        }
        let tokens = unsafe { h15_bridge::view(tokens, n, 32768) }?;
        let ubatch = unsafe { h15_bridge::view(ubatch, n, 32768) }?;
        let hashes = unsafe { bytes(leaves, leaves_len) }.map_err(|_| "invalid leaves span")?;
        for (i, row) in hashes.chunks_exact(STRIDE).enumerate() {
            if tokens[i] < 0
                || !(1..=positions).contains(&ubatch[i])
                || row[STRIDE - 32..]
                    != *blake3::hash(&meta(i as u32, ubatch[i], tokens[i] as u32)).as_bytes()
                || row.chunks_exact(32).any(|h| h == [0; 32])
            {
                return Err("invalid Kev-4B trace leaves or position metadata".into());
            }
        }
        let rc = unsafe {
            crate::nexus_ai_commit_kev_trace(
                positions,
                leaves,
                leaves_len,
                sequence,
                sequence_len,
                answer,
                answer_len,
                out,
            )
        };
        (rc == 0)
            .then_some(())
            .ok_or_else(|| "invalid Kev-4B trace commitment".into())
    })
}

fn attention_matches(body: &[u8], trace_root: &[u8], path: &[u64], prev: &[u8]) -> bool {
    let Some(opening) = AttnOpening::decode(body) else {
        return false;
    };
    if opening.path != path
        || keryx_verifiable_inference::seq::trace_root(&opening.pos_root, &opening.seq_root)
            != trace_root
    {
        return false;
    }
    if let Some(&child) = path.last() {
        // The runtime verifier checks the draw geometry and authenticates this
        // selected child against the root of the supplied previous partials.
        let Ok(child) = usize::try_from(child) else {
            return false;
        };
        let width = opening.parent.len();
        return width > 8
            && width.is_multiple_of(2)
            && keryx_verifiable_inference::attn_blocks::decode_partials(prev, (width - 8) / 2)
                .is_some()
            && keryx_verifiable_inference::attn_blocks::partial_opening(
                prev,
                (width - 8) / 2,
                child,
            )
            .is_some_and(|(parent, proof)| {
                parent == opening.parent && proof == opening.parent_path
            });
    }
    prev.is_empty() && opening.parent.is_empty()
}

fn opening(
    pieces: &[&[u8]],
    response: &[u8],
    trace_root: &[u8],
    path: &[u64],
    prev: &[u8],
) -> Option<Vec<u8>> {
    if pieces
        .iter()
        .any(|b| !(34..=MAX_PIECE).contains(&b.len()) || &b[1..33] != response)
    {
        return None;
    }
    if !path.is_empty() {
        return match pieces {
            [phase] if attention_matches(phase, trace_root, path, prev) => Some(phase.to_vec()),
            _ => None,
        };
    }
    let (chain, tail) = pieces.split_last_chunk::<4>()?;
    let [attention, recurrent, decision, residual] = tail;
    // 15 is a split chain piece. 17/18 are the chain/root variants with pre-norm.
    let chain_ok = match chain {
        [one] => matches!(one[0], 3 | 7 | 17 | 18),
        [_, ..] if chain.len() <= MAX_PIECES - 4 => chain.iter().all(|b| b[0] == 15),
        _ => false,
    };
    (chain_ok
        && recurrent[0] == 6
        && decision[0] == 9
        && residual[0] == 8
        && attention_matches(attention, trace_root, path, prev))
    .then(|| bundle(pieces))
}

fn bundle(pieces: &[&[u8]]) -> Vec<u8> {
    if let [piece] = pieces {
        return piece.to_vec();
    }
    let mut out = vec![BUNDLE, pieces.len() as u8];
    for piece in pieces {
        out.extend_from_slice(&(piece.len() as u32).to_le_bytes());
        out.extend_from_slice(piece);
    }
    out
}

/// Assemble the pool wire body from unsigned, independently verified replay
/// pieces. The replay provider verifies proofs against the model and seed.
/// # Safety
/// Each pointer covers its declared, disjoint span. The response and trace root each cover 32 bytes.
/// Free the returned buffer with nexus_h15_buffer_free.
#[no_mangle]
pub unsafe extern "C" fn nexus_ai_pool_kev_opening(
    pieces: *const h15_bridge::Buffer,
    count: usize,
    response: *const u8,
    trace_root: *const u8,
    path: *const u64,
    path_len: usize,
    prev: *const u8,
    prev_len: usize,
    out: *mut h15_bridge::Buffer,
) -> i32 {
    h15_bridge::guard(|| {
        if !(1..=MAX_PIECES).contains(&count) || path_len > 16 || prev_len > MAX_PIECE {
            return Err("invalid H18 opening bounds".into());
        }
        let pieces = unsafe { h15_bridge::view(pieces, count, MAX_PIECES) }?;
        let pieces = pieces
            .iter()
            .map(|b| unsafe { bytes(b.data, b.length) })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "invalid opening piece span")?;
        let response = unsafe { bytes(response, 32) }.map_err(|_| "invalid response span")?;
        let trace_root = unsafe { bytes(trace_root, 32) }.map_err(|_| "invalid trace root span")?;
        let path = unsafe { h15_bridge::view(path, path_len, 16) }?;
        let prev = unsafe { bytes(prev, prev_len) }.map_err(|_| "invalid partials span")?;
        let body = opening(&pieces, response, trace_root, path, prev)
            .ok_or("invalid H18 opening pieces")?;
        unsafe { h15_bridge::output_bounded(body, out, MAX_BUNDLE) }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use keryx_verifiable_inference::{attn_blocks, chain, merkle::b3_root, seq::trace_root};

    #[test]
    fn abi16_decision_response_round_trip() {
        let tokens = [248050, 248062];
        let ubatch = [2, 2];
        let mut leaves = vec![[1; 32]; 2 * 563];
        for i in 0..2 {
            leaves[(i + 1) * 563 - 1] =
                *blake3::hash(&chain::meta(i as u32, 2, tokens[i] as u32)).as_bytes();
        }
        let sequence = vec![[2; 32]; 2304];
        let mut answer = b"KXDA\x01".to_vec();
        answer.extend_from_slice(&0u32.to_le_bytes());
        answer.extend_from_slice(&0.5f32.to_le_bytes());
        let mut commitment = [0; 73];
        let commit = |leaves: &[[u8; 32]], out: &mut [u8; 73]| unsafe {
            nexus_ai_pool_kev_commit(
                2,
                32,
                tokens.as_ptr(),
                ubatch.as_ptr(),
                leaves.as_ptr().cast(),
                leaves.len() * 32,
                sequence.as_ptr().cast(),
                sequence.len() * 32,
                answer.as_ptr(),
                answer.len(),
                out.as_mut_ptr(),
            )
        };
        assert_eq!(commit(&leaves, &mut commitment), 0);
        let pos = b3_root(&[b3_root(&leaves[..563]), b3_root(&leaves[563..])]);
        assert_eq!(
            hex::encode(pos),
            "137e6cb875ef0491f29ec2ad0c50d94282bdd19888cd72f5713cd31fd381d21b"
        );
        assert_eq!(&commitment[..32], &trace_root(&pos, &b3_root(&sequence)));
        assert_eq!(&commitment[32..41], &[2, 0, 0, 0, 2, 0, 0, 0, 2]);
        assert_eq!(&commitment[41..], blake3::hash(&answer).as_bytes());
        let mut body = [0; 32];
        let mut size = body.len();
        assert_eq!(
            unsafe {
                crate::nexus_ai_wrap_kev_answer(
                    answer.as_ptr(),
                    answer.len(),
                    commitment.as_ptr(),
                    commitment.len(),
                    body.as_mut_ptr(),
                    &mut size,
                )
            },
            0
        );
        assert_eq!(&body[13..size], b"\0\0\0\0KXTK");
        let (plain, generated) = keryx_verifiable_inference::answer::decode(&body[..size]).unwrap();
        assert_eq!(plain, answer);
        assert!(generated.is_empty());
        leaves[562][0] ^= 1;
        assert_ne!(commit(&leaves, &mut commitment), 0);
    }

    #[test]
    fn unsigned_bundle_and_attention_continuation_round_trip() {
        let response = [19; 32];
        let mut attention = AttnOpening {
            response_txid: response,
            ..Default::default()
        };
        let root = trace_root(&attention.pos_root, &attention.seq_root);
        let partial = attn_blocks::encode_partial(&keryx_verifiable_inference::attn::Partial {
            o: vec![0.0],
            m: 0.0,
            l: 1.0,
        });
        attention.partials = partial.repeat(2);
        let initial_attention = attention.encode();
        let proofs: Vec<_> = [15, 15, 6, 9, 8]
            .into_iter()
            .map(|tag| {
                let mut proof = vec![0; MAX_PIECE];
                proof[0] = tag;
                proof[1..33].copy_from_slice(&response);
                proof
            })
            .collect();
        let pieces = [
            &proofs[0][..],
            &proofs[1],
            &initial_attention,
            &proofs[2],
            &proofs[3],
            &proofs[4],
        ];
        let body = opening(&pieces, &response, &root, &[], &[]).unwrap();
        assert!(body.len() > 512 << 10);
        assert_eq!(&body[..2], &[0xb0, 6]);
        let mut rest = &body[2..];
        for expected in pieces {
            let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
            assert_eq!(&rest[4..4 + len], expected);
            rest = &rest[4 + len..];
        }
        assert!(rest.is_empty());
        let mut swapped = pieces;
        swapped.swap(4, 5);
        assert!(opening(&swapped, &response, &root, &[], &[]).is_none());
        assert!(opening(&pieces, &[20; 32], &root, &[], &[]).is_none());
        assert!(opening(&pieces, &response, &[1; 32], &[], &[]).is_none());

        let previous = std::mem::take(&mut attention.partials);
        attention.path.push(1);
        (attention.parent, attention.parent_path) =
            attn_blocks::partial_opening(&previous, 1, 1).unwrap();
        let phase = attention.encode();
        assert_eq!(bundle(&[&phase]), phase);
        let bare = opening(&[&phase], &response, &root, &[1], &previous).unwrap();
        assert_eq!(AttnOpening::decode(&bare).unwrap(), attention);
        assert!(opening(&[&phase], &response, &root, &[0], &previous).is_none());
        assert!(opening(&[&phase], &response, &root, &[1], &partial).is_none());
    }
}
