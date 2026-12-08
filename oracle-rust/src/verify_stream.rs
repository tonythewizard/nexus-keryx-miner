//! Local bounded transport; consensus verification is shared with verify-real.
use std::io::{self, Read, Write};

use crate::platform::cpu_ns;

pub fn run() {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut last_id = 0;
    let mut context = Vec::with_capacity(225 + 2 * 1024 * 1024);
    let mut trace = vec![0u8; 28 + 257 * 1024 + 256 * 8];
    let mut proof = Vec::with_capacity(2 * 1024 * 1024);
    let mut response = Vec::with_capacity(2112);
    loop {
        let mut header = [0u8; 28];
        let n = input.read(&mut header[..1]).expect("read verification frame");
        if n == 0 { return; }
        input.read_exact(&mut header[1..]).expect("truncated verification frame");
        let kind = &header[..4];
        assert!(matches!(kind, b"NXVR" | b"NXKP" | b"NXKS" | b"NXKM" | b"NXKB" | b"NXRP" | b"NXRB" | b"NXQP" | b"NXQB" | b"NXAP" | b"NXAB" | b"NXAU" | b"NXTP" | b"NXTF" | b"NXTB"));
        assert_eq!(u32::from_le_bytes(header[4..8].try_into().unwrap()), 1);
        let id = u64::from_le_bytes(header[8..16].try_into().unwrap());
        assert!(id > last_id, "replayed verification frame");
        last_id = id;
        let context_len = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
        let trace_len = u32::from_le_bytes(header[20..24].try_into().unwrap()) as usize;
        let proof_len = u32::from_le_bytes(header[24..28].try_into().unwrap()) as usize;
        if kind == b"NXKS" {
            assert!(context_len <= (112 << 10) + 308 && trace_len == 0 && proof_len == 0);
            context.resize(context_len, 0);
            input.read_exact(&mut context).expect("truncated signed decision capture");
            let result = crate::decision::verify_signed(&context);
            response.clear();
            response.extend_from_slice(b"NXKV");
            response.extend_from_slice(&1u32.to_le_bytes());
            response.extend_from_slice(&id.to_le_bytes());
            response.extend_from_slice(&u32::from(result.is_err()).to_le_bytes());
            response.extend_from_slice(blake3::hash(&context).as_bytes());
            output.write_all(&response).expect("signed decision verification response");
            output.flush().expect("signed decision verification flush");
            continue;
        }
        if matches!(kind, b"NXKP" | b"NXKM" | b"NXKB" | b"NXRP" | b"NXRB" | b"NXQP" | b"NXQB" | b"NXAP" | b"NXAB" | b"NXAU" | b"NXTP" | b"NXTF" | b"NXTB") {
            let plan = if kind == b"NXKP" {
                assert_eq!(context_len, 32);
                assert!(trace_len <= 1 << 20 && proof_len == 0);
                context.resize(context_len + trace_len, 0);
                input.read_exact(&mut context).expect("truncated decision request");
                crate::decision::plan(&context[..32], &context[32..])
            } else if kind == b"NXKM" {
                assert!(context_len > 0 && context_len <= 1 << 20 && trace_len == 0 && proof_len == 0);
                context.resize(context_len, 0);
                input.read_exact(&mut context).expect("truncated decision manifest");
                crate::decision::manifest_plan_bytes(&context)
            } else {
                let cap = if kind == b"NXKB" { 40 << 20 } else if matches!(kind, b"NXQB" | b"NXAB" | b"NXAU" | b"NXTF" | b"NXTB") { 8 << 20 } else { 2 << 20 };
                assert!(context_len > 0 && context_len <= 1 << 20 && trace_len <= cap && proof_len == 0);
                context.resize(context_len + trace_len, 0);
                input.read_exact(&mut context).expect("truncated residual request");
                let (manifest, frame) = context.split_at(context_len);
                let mut proof = Vec::new();
                let result = if kind == b"NXKB" {
                    crate::decision::build_pool_opening(manifest, frame, &mut proof)
                } else if matches!(kind, b"NXQP" | b"NXQB") {
                    crate::recurrent::run_bytes(manifest, kind == b"NXQB", frame, &mut proof)
                } else if matches!(kind, b"NXAP" | b"NXAB" | b"NXAU") {
                    crate::attention::run_bytes(manifest, kind != b"NXAP", frame, &mut proof)
                } else if matches!(kind, b"NXTP" | b"NXTF" | b"NXTB") {
                    let mode = match kind {
                        b"NXTP" => "plan-h18-trace",
                        b"NXTF" => "plan-h18-trace-weights",
                        _ => "build-h18-trace",
                    };
                    crate::trace_piece::run_bytes(manifest, mode, frame, &mut proof)
                } else {
                    crate::residual::run_bytes(manifest, kind == b"NXRB", frame, &mut proof)
                };
                if let Err(reason) = result {
                    eprintln!("Kev audit rejected: {reason}");
                }
                result.map(|_| proof)
            };
            response.clear();
            response.extend_from_slice(b"NXKA");
            response.extend_from_slice(&1u32.to_le_bytes());
            response.extend_from_slice(&id.to_le_bytes());
            response.extend_from_slice(&u32::from(plan.is_err()).to_le_bytes());
            response.extend_from_slice(blake3::hash(&context).as_bytes());
            let bytes = plan.unwrap_or_default();
            response.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            output.write_all(&response).expect("decision plan response");
            output.write_all(&bytes).expect("decision plan bytes");
            output.flush().expect("decision plan flush");
            continue;
        }
        assert_eq!(context_len, 225);
        assert_eq!(trace_len, 28 + 257 * 1024 + 256 * 8);
        assert!(proof_len > 0 && proof_len <= 2 * 1024 * 1024);
        context.resize(context_len, 0);
        input.read_exact(&mut context[..context_len]).expect("truncated context");
        input.read_exact(&mut trace).expect("truncated trace");
        proof.resize(proof_len, 0);
        input.read_exact(&mut proof[..proof_len]).expect("truncated proof");
        assert_eq!(u32::from_le_bytes(context[221..225].try_into().unwrap()) as usize, proof_len);
        context.extend_from_slice(&proof);
        let start = cpu_ns();
        let summary = crate::real_verify::verify_bytes(&context, &trace, &proof);
        let used = cpu_ns().checked_sub(start).expect("invalid CPU interval");
        assert!(summary.len() <= 2048);
        response.clear();
        response.extend_from_slice(b"NXVA");
        response.extend_from_slice(&1u32.to_le_bytes());
        response.extend_from_slice(&id.to_le_bytes());
        response.extend_from_slice(&0u32.to_le_bytes());
        response.extend_from_slice(&used.to_le_bytes());
        response.extend_from_slice(blake3::hash(&proof).as_bytes());
        response.extend_from_slice(&(summary.len() as u32).to_le_bytes());
        response.extend_from_slice(summary.as_bytes());
        output.write_all(&response).expect("verification response write failed");
        output.flush().expect("verification response flush failed");
    }
}
