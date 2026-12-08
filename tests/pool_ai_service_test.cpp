#include "keryx/nexus/replay_boundary.hpp"
#include "keryx/nexus/pool_ai_service.hpp"
#include "keryx/nexus/stratum_v4_client.hpp"
#include <algorithm>
#include <chrono>
#include <fstream>
#include <random>
#include <google/protobuf/struct.pb.h>
#include <google/protobuf/util/json_util.h>
#include <iostream>
#include <stdexcept>
#include <zlib.h>
#include <openssl/evp.h>
using namespace keryx::nexus;
void check(bool b, const char *s) {
  if (!b)
    throw std::runtime_error(s);
}
google::protobuf::Struct parse(const std::string &s) {
  google::protobuf::Struct o;
  check(google::protobuf::util::JsonStringToMessage(s, &o).ok(), "JSON");
  return o;
}
std::vector<std::string> answer_key(const std::string &s) {
  const auto o = parse(s);
  const auto &args = o.fields().at("params").list_value().values();
  check(args.size() == 6, "answer parameter count");
  std::vector<std::string> key{o.fields().at("method").string_value()};
  for (int i = 0; i < 5; ++i)
    key.push_back(args[i].string_value());
  for (auto name : {"trace", "body"})
    key.push_back(args[5].struct_value().fields().at(name).string_value());
  return key;
}
// The replay callback supplies synthetic proof bodies. The attention body uses
// the actual wire field layout so the Rust bridge decodes the path and partials.
std::vector<std::uint8_t> attention_fixture(const ai::PoolAiService::Hash &response,
    const ai::PoolAiService::Hash &pos, const ai::PoolAiService::Hash &seq,
    std::span<const std::uint64_t> path, std::span<const std::uint8_t> prev) {
  std::vector<std::uint8_t> body{5};
  for (const auto &hash : {response, pos, seq})
    body.insert(body.end(), hash.begin(), hash.end());
  // Three empty entries, norm/position/query lists, output leaf, two
  // sequence spans, anchor path and three lists of anchor/absorb chunks.
  body.resize(body.size() + 3 * 7 + 3 + 5 + 2 * 10 + 4, 0);
  body.push_back(static_cast<std::uint8_t>(path.size()));
  for (auto child : path)
    for (unsigned i = 0; i < 8; ++i)
      body.push_back(static_cast<std::uint8_t>(child >> (8 * i)));
  body.insert(body.end(), {static_cast<std::uint8_t>(prev.size()), 0, 0, 0});
  body.insert(body.end(), prev.begin(), prev.end());
  body.resize(body.size() + 1 + 4 + 10, 0);
  return body;
}

extern "C" int nexus_ai_kev_replay_roots(std::uint32_t, const std::uint8_t *,
    std::size_t, const std::uint8_t *, std::size_t, std::uint8_t *, std::size_t);

void test_h18(const std::filesystem::path &root) {
  using Service = ai::PoolAiService;
  constexpr auto daa = consensus::h18_activation_daa;
  const auto model = stratum::hex_encode_bytes(ai::kev_4b_model_id);
  const std::string request(64, 'a'), upper(64, 'A'), response(64, '2'), seed(64, '4');
  const std::string binary{"\x00\xff\x80" "KX", 5};
  // One final raw DEFLATE stored block containing the binary prompt.
  const std::string packed = std::string("\x00KZ\x01\x01\x05\x00\xfa\xff", 9) + binary;
  std::string encoded(4 * ((packed.size() + 2) / 3), '\x00');
  EVP_EncodeBlock(reinterpret_cast<unsigned char *>(encoded.data()),
                  reinterpret_cast<const unsigned char *>(packed.data()), packed.size());
  const auto prefix = R"({"id":12,"method":"mining.ai_request","params":[")" + upper +
      R"(",")" + response + R"(",")" + request + R"(",")" + model + R"(",")";
  const auto wire = prefix + encoded + R"(",0,"42",{"trace":{"tier":0,"upload":"https://example.invalid/record"}}]})";
  const auto replace = [](std::string value, std::string_view from, std::string_view to) {
    return value.replace(value.find(from), from.size(), to);
  };
  const auto packed_length = packed.size();
  std::size_t expected_length = packed_length;
  const std::vector<std::uint8_t> partial{0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0x3f};
  unsigned inferred = 0, replayed = 0;
  bool bad_capture = false, bad_order = false, startup_check = false;
  Service::H18Callbacks callbacks;
  callbacks.infer = [&](auto prompt, const auto &hash, auto prompt_len) {
    if (startup_check) {
      check(prompt.starts_with("KXDQ") && prompt.size() == prompt_len && hash.front() == 0x5a,
            "H18 startup check did not use a bounded decision fixture");
    } else {
      check(prompt == binary && prompt_len == expected_length && stratum::hex_encode_bytes(hash) == request,
            "H18 binary prompt, request hash, or opened length changed");
    }
    ++inferred;
    opoi::KevDecisionTrace c;
    c.prompt.tokens = {248050, 248062};
    c.prompt.prompt_positions = 2;
    c.prompt.ubatch = {2, 2};
    Service::Hash fill;
    fill.fill(1);
    c.prompt.leaves.resize(2 * 563, fill);
    for (unsigned i = 0; i < 2; ++i) {
      std::vector<std::uint8_t> meta;
      for (const auto word : {i, 2U, static_cast<unsigned>(c.prompt.tokens[i])})
        for (unsigned byte = 0; byte < 4; ++byte)
          meta.push_back(static_cast<std::uint8_t>(word >> (8 * byte)));
      c.prompt.leaves[(i + 1) * 563 - 1] = consensus::blake3_hash(meta);
    }
    fill.fill(2);
    c.prompt.sequence_roots.emplace(2304, fill);
    c.positions = {0, 1};
    c.head_rows.resize(2);
    c.head_rows[0][256] = 4;
    c.head_rows[1][0] = 2;
    c.answer = {'K', 'X', 'D', 'A', 1, 0, 0, 0, 0, 0, 0, 0, 0x3f};
    if (bad_capture)
      c.answer.back() ^= 1;
    return c;
  };
  callbacks.open = [&](const auto &c, const auto &context, const auto &hash, auto path, auto prev) {
    ++replayed;
    check(c.prompt.tokens == std::vector<std::int32_t>{248050, 248062} &&
              c.head_rows[0][256] == 4 && context.accepted_daa == daa &&
              (startup_check ? (context.draw_seed.front() == 0x49 && hash.front() == 0x5a)
                             : (stratum::hex_encode_bytes(context.draw_seed) == seed &&
                                stratum::hex_encode_bytes(hash) == request)),
          "H18 replay data changed");
    std::array<Service::Hash, 4> roots{};
    check(nexus_ai_kev_replay_roots(2, c.prompt.leaves.front().data(), 2 * 563 * 32,
              c.prompt.sequence_roots->front().data(), 2304 * 32, roots.front().data(),
              roots.size() * 32) == 0 && roots.back() == context.commitment.trace.root,
          "H18 replay commitment changed");
    const auto &response_id = context.response_id;
    const auto pos_root = stratum::parse_hash32_hex(
        "137e6cb875ef0491f29ec2ad0c50d94282bdd19888cd72f5713cd31fd381d21b");
    auto attention = attention_fixture(response_id, pos_root, roots[2], path, prev);
    if (!path.empty()) {
      check(path.size() == 1 && path.front() == 0 && std::ranges::equal(prev, partial),
            "H18 continuation path or partials changed");
      return std::vector<std::vector<std::uint8_t>>{attention};
    }
    const auto piece = [&](std::uint8_t tag) {
      std::vector<std::uint8_t> body((112U << 10) - 33, tag);
      std::copy(response_id.begin(), response_id.end(), body.begin() + 1);
      return body;
    };
    return std::vector{piece(15), piece(15), attention, piece(6),
                       piece(bad_order ? 8 : 9), piece(bad_order ? 9 : 8)};
  };
  const auto canonical = [](const auto &obj) {
    check(obj.fields().at("jsonrpc").string_value() == "2.0" &&
              obj.fields().at("error").kind_case() == google::protobuf::Value::kNullValue &&
              !obj.fields().contains("id"), "H18 result envelope changed");
  };
  const auto refuse = [&](Service &service, const std::string &candidate, std::string_view worker) {
    try {
      service.handle("pool-A", worker, candidate, daa);
    } catch (const std::exception &) {
      return;
    }
    throw std::runtime_error("H18 malformed or conflicting request accepted");
  };
  const auto body_args = [](auto &obj) -> const auto & {
    return obj.fields().at("params").list_value().values();
  };
  std::vector<std::string> first;
  {
    Service service(root, ai::kev_4b_model_id, {}, {}, callbacks);
    startup_check = true;
    service.self_test_h18();
    check(inferred == 1 && replayed == 1, "H18 startup check skipped a callback");
    bad_order = true;
    bool refused_startup = false;
    try {
      service.self_test_h18();
    } catch (const std::exception &) {
      refused_startup = true;
    }
    check(refused_startup, "H18 startup check accepted invalid opening order");
    bad_order = startup_check = false;
    inferred = replayed = 0;
    for (const auto &invalid : {
           replace(wire, encoded, "@@@@"), replace(wire, encoded, "YR=="),
           replace(wire, ",0,", ",16,"), replace(wire, ",0,", ",0.0,"),
           replace(wire, ",0,", R"(,"0",)"), replace(wire, upper, std::string(64, 'b')),
           replace(wire, response, std::string(64, 'z')), replace(wire, model, std::string(64, '3')),
           replace(wire, R"("42")", R"("-1")"), replace(wire, R"("tier":0)", R"("tier":1)"),
           replace(wire, R"("tier":0)", R"("tier":0,"prompt_len":null)"),
           replace(wire, R"("tier":0)", R"("tier":0,"attention":false)"),
           replace(wire, R"("tier":0)", R"("tier":0,"chain":false)"),
           replace(wire, "https://", "ftp://")})
      refuse(service, invalid, "decision");
    check(inferred == 0, "H18 malformed request reached inference");
    bad_capture = true;
    refuse(service, wire, "decision");
    bad_capture = false;
    auto out = service.handle("pool-A", "decision", wire, daa);
    canonical(parse(out));
    first = answer_key(out);
    check(first[0] == "mining.ai_response" && first[1] == "decision" &&
              first[2] == upper && first[3] == request && first[4] == model &&
              first[5].empty() && first[6].size() == 146 &&
              first[6].substr(64, 18) == "020000000200000002" &&
              first[7] == "4b58444101000000000000003f000000004b58544b",
          "H18 response commitment or wrapped body changed");
    check(answer_key(service.handle("pool-A", "decision", replace(wire, "12", "13"), daa)) ==
              first && inferred == 2, "H18 dispatch ID changed duplicate identity");
    refuse(service, replace(wire, encoded, "YWJjZA=="), "decision");
    refuse(service, replace(wire, response, std::string(64, '5')), "decision");
    expected_length = 1;
    (void)service.handle("pool-A", "declared",
        replace(wire, R"("tier":0)", R"("tier":0,"prompt_len":1)"), daa);
  }

  Service restored(root, ai::kev_4b_model_id, {}, {}, callbacks);
  check(answer_key(restored.handle("pool-A", "decision", wire, daa)) == first &&
            inferred == 3, "H18 custody lost after restart");
  const auto open_prefix = R"({"method":"mining.ai_opening","params":[")" +
      upper + R"(",")" + response + R"(",")" + seed + R"(",)";
  const auto opening = open_prefix + R"([],""]})";
  const auto failure = [&](const std::string &candidate) {
    const auto obj = parse(restored.handle("pool-A", "decision", candidate));
    canonical(obj);
    check(body_args(obj)[4].string_value().empty() && !body_args(obj)[5].string_value().empty(),
          "Invalid H18 replay released a body");
  };
  bad_order = true;
  failure(replace(opening, response, std::string(64, '6')));
  bad_order = false;
  auto initial = parse(restored.handle("pool-A", "decision", opening, daa - 1));
  canonical(initial);
  const auto &args = body_args(initial);
  check(initial.fields().at("method").string_value() == "mining.ai_opening_result" &&
            args[0].string_value() == "decision" && args[1].string_value() == request &&
            args[2].string_value() == response && args[3].list_value().values_size() == 0 &&
            args[5].string_value().empty(), "H18 initial opening routing or fields changed");
  const auto bundle = stratum::hex_decode_bytes(args[4].string_value());
  check(bundle.size() > 512U * 1024 && bundle[0] == 0xb0 && bundle[1] == 6, "H18 bundle framing");
  std::size_t offset = 2;
  for (auto tag : {15, 15, 5, 6, 9, 8}) {
    check(bundle.size() - offset >= 5, "Truncated H18 opening piece");
    std::uint32_t size{};
    for (unsigned i = 0; i < 4; ++i)
      size |= std::uint32_t(bundle[offset++]) << (8 * i);
    check(size >= 33 && size <= bundle.size() - offset && bundle[offset] == tag &&
              stratum::hex_encode_bytes(std::span(bundle).subspan(offset + 1, 32)) == response,
          "H18 opening order, length, or unsigned response binding changed");
    offset += size;
  }
  check(offset == bundle.size(), "Trailing H18 opening bundle bytes");
  const auto phase = open_prefix + R"([0],")" + stratum::hex_encode_bytes(partial) + R"("]})";
  const auto resumed = parse(restored.handle("pool-A", "decision", phase));
  canonical(resumed);
  check(body_args(resumed)[3].list_value().values_size() == 1 &&
            body_args(resumed)[4].string_value().starts_with("05" + response) &&
            body_args(resumed)[5].string_value().empty() && replayed == 3,
        "H18 attention continuation was wrapped or lost");
  failure(replace(opening, response, std::string(64, '7')));
  failure(replace(phase, "[0]", R"(["0"])"));
  failure(replace(phase, "[0]", "[0.0]"));
  failure(replace(phase, "]}", R"(,"ftp://example.invalid/record"]})"));
  check(replayed == 3, "Invalid opening reached replay");
  bool refused_path = false;
  try {
    restored.handle("pool-A", "decision", replace(opening, "[]", "[0]"));
  } catch (const std::exception &) {
    refused_path = true;
  }
  check(refused_path && replayed == 3, "Opening path required previous partials");
}

int main(int argc, char **argv) {
  try {
    check(argc == 2, "private test root required");
    // The corruption case leaves its record intact. Give each run new storage
    // while keeping the same directory across the simulated worker restarts.
    const auto run_tick = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto root = std::filesystem::absolute(argv[1]) /
        ("run-" + std::to_string(run_tick) + "-" + std::to_string(std::random_device{}()));
    auto model = stratum::parse_hash32_hex(std::string(64, '3'));
    std::string request(64, '1'), response(64, '2'), seed(64, '4');
    const auto wire =
        "{\"method\":\"mining.ai_request\",\"params\":[\"" + request + "\",\"" +
        request + "\",\"" + request + "\",\"" + std::string(64, '3') +
        "\",\"YQBi\",16,\"18446744073709551615\",{\"trace\":{\"tier\":0,"
        "\"prompt_len\":3,\"chain\":true,\"attention\":true}}]}";
    unsigned inferences = 0, openings = 0;
    auto infer = [&](std::string_view prompt, std::uint32_t tokens,
                     const auto &, std::uint32_t) {
      ++inferences;
      check(prompt == std::string_view("a\0b", 3) && tokens == 16,
            "NUL prompt changed");
      ai::PoolAiService::Capture c;
      c.answer.answer = "OK";
      c.answer.sealed_plaintext = {1, 2, 3};
      c.answer.commitment.fill(0);
      c.answer.commitment[33] = 1;
      c.record = {6, 7, 8};
      return c;
    };
    auto open = [&](auto capture, const auto &, const auto &, const auto &,
                    auto path, auto prev) {
      ++openings;
      check(capture.size() == 3 && capture[0] == 6, "stored capture changed");
      if (!path.empty())
        check(path[0] == 3 && prev[0] == 0xaa, "attention phase changed");
      return std::vector<std::uint8_t>{0xb0, 0};
    };
    std::string first;
    {
      ai::PoolAiService svc(root, model, infer, open);
      first = svc.handle("pool-A", "synthetic", wire);
      check(answer_key(first) ==
                    answer_key(svc.handle("pool-A", "synthetic", wire)) &&
                inferences == 1,
            "duplicate regenerated answer");
    }
    // Simulate a crash after file fsync but before publishing the final name.
    for (auto &dir : std::filesystem::directory_iterator(root))
      for (auto &entry : std::filesystem::directory_iterator(dir.path()))
        if (entry.path().extension() == ".trace") {
          auto pending = entry.path();
          pending += ".new";
          std::filesystem::rename(entry.path(), pending);
        }
    ai::PoolAiService restarted(root, model, infer, open);
    check(answer_key(restarted.handle("pool-A", "synthetic", wire)) ==
                  answer_key(first) &&
              inferences == 1,
          "restart lost immutable answer");
    auto opening = "{\"method\":\"mining.ai_opening\",\"params\":[\"" +
                   request + "\",\"" + response + "\",\"" + seed +
                   "\",[],\"\"]}";
    {
      std::vector<unsigned> passes;
      bool pending = false;
      ai::PoolAiService service(root, model, infer,
          [&](auto, const auto &, const auto &, const auto &, auto, auto) {
            for (unsigned pass = 0; pass < 3; ++pass) {
              try {
                ai::OpeningReplayBoundary::checkpoint();
              } catch (const ai::OpeningReplayYielded &) {
                // Model the Rust replay bridge translating a C++ yield to a failed callback.
                pending = false;
                throw std::runtime_error("replay callback interrupted");
              }
              passes.push_back(pass);
              if (pass == 0 && passes.size() == 1) pending = true;
            }
            return std::vector<std::uint8_t>{0xb0, 0};
          });
      bool yielded = false;
      try {
        service.handle("pool-A", "synthetic", opening, 0, [&] { return pending; });
      } catch (const ai::OpeningReplayYielded &) {
        yielded = true;
      }
      check(yielded && passes == std::vector<unsigned>{0}, "opening crossed a requested yield");
      check(answer_key(service.handle("pool-A", "synthetic", wire)) == answer_key(first),
            "live answer could not use the dispatcher while replay was yielded");
      service.handle("pool-A", "synthetic", opening, 0, [&] { return pending; });
      check(passes == std::vector<unsigned>{0, 0, 1, 2}, "opening did not restart from pass zero");
    }
    auto good = parse(restarted.handle("pool-A", "synthetic", opening,
                                       consensus::h18_activation_daa));
    check(!good.fields().contains("jsonrpc"), "H15 opening switched wire eras");
    check(good.fields()
                  .at("params")
                  .list_value()
                  .values(5)
                  .string_value()
                  .empty() &&
              openings == 1,
          "opening failed");
    auto foreign = parse(restarted.handle("pool-B", "synthetic", opening));
    check(!foreign.fields()
                  .at("params")
                  .list_value()
                  .values(5)
                  .string_value()
                  .empty() &&
              openings == 1,
          "cross-pool trace leaked");
    auto changed = opening;
    changed.replace(changed.find(response), 64, std::string(64, '7'));
    auto bad = parse(restarted.handle("pool-A", "synthetic", changed));
    check(!bad.fields()
                  .at("params")
                  .list_value()
                  .values(5)
                  .string_value()
                  .empty() &&
              openings == 1,
          "response rebound");
    auto phase = opening;
    phase.replace(phase.find("[],\"\""), 5, "[3],\"aa\"");
    check(parse(restarted.handle("pool-A", "synthetic", phase))
                  .fields()
                  .at("params")
                  .list_value()
                  .values(5)
                  .string_value()
                  .empty() &&
              openings == 2,
          "attention continuation failed");
    auto invalid = wire;
    invalid.replace(invalid.find("YQBi"), 4, "YQ==");
    bool refused = false;
    try {
      restarted.handle("pool-A", "synthetic", invalid);
    } catch (...) {
      refused = true;
    }
    check(refused && inferences == 1, "conflicting prompt was accepted");
    const auto test_refusal = [&](std::string invalid_wire, std::uint64_t daa) {
      bool blocked = false;
      try {
        restarted.handle("pool-A", "synthetic", invalid_wire, daa);
      } catch (const std::exception &) {
        blocked = true;
      }
      check(blocked && inferences == 1, "ineligible request reached inference or stored answer");
    };
    const auto v5 = consensus::pom_v5_activation_daa;
    for (const auto &[field, replacement] : {
             std::pair{R"("chain":true)", R"("chain":false)"},
             std::pair{R"("attention":true)", R"("attention":false)"},
             std::pair{R"("tier":0)", R"("tier":1)"}}) {
      auto invalid_wire = wire;
      invalid_wire.replace(invalid_wire.find(field), std::string_view(field).size(), replacement);
      test_refusal(std::move(invalid_wire), v5);
    }
    test_refusal(wire.substr(0, wire.find(R"(,{"trace")")) + "]}", v5);
    test_refusal(wire, consensus::h18_activation_daa);
    auto compressed_bound = wire;
    compressed_bound.replace(compressed_bound.find("\"prompt_len\":3"), 14,
                             "\"prompt_len\":2");
    {
      ai::PoolAiService compressed(root / "compressed", model, infer, open);
      check(!compressed.handle("pool-A", "synthetic", compressed_bound).empty(),
            "compressed trace bound confused with decoded byte length");
    }
    check(inferences == 2, "compressed request did not reach inference");
    {
      ai::PoolAiService binding(root / "binding-check", model, infer,
                                [](auto, const auto &, const auto &response,
                                   const auto &, auto, auto) {
                                  if (response[0] == 0x99)
                                    throw std::runtime_error(
                                        "synthetic replay failure");
                                  return std::vector<std::uint8_t>{0xb0, 0};
                                });
      (void)binding.handle("pool-A", "synthetic", wire);
      auto invalid_opening = opening;
      invalid_opening.replace(invalid_opening.find(response), 64,
                              std::string(64, '9'));
      auto failed =
          parse(binding.handle("pool-A", "synthetic", invalid_opening));
      check(!failed.fields()
                 .at("params")
                 .list_value()
                 .values(5)
                 .string_value()
                 .empty(),
            "failed replay returned an opening");
      auto recovered = parse(binding.handle("pool-A", "synthetic", opening));
      check(recovered.fields()
                .at("params")
                .list_value()
                .values(5)
                .string_value()
                .empty(),
            "failed replay poisoned response binding");
    }
    check(inferences == 3, "response binding test did not infer exactly once");
    {
      ai::PoolAiService aliases(root / "alias-check", model, infer, open);
      (void)aliases.handle("stratum+tcp://krx.suprnova.cc:4404", "synthetic",
                           wire);
      const auto result = parse(aliases.handle(
          "stratum+ssl://stratum-eu2.suprnova.cc:4405", "synthetic", opening));
      check(result.fields()
                .at("params")
                .list_value()
                .values(5)
                .string_value()
                .empty(),
            "same-pool alias lost retained trace");
      const auto foreign = parse(aliases.handle(
          "stratum+tcp://s1.keryxpool.com:4401", "synthetic", opening));
      check(!foreign.fields()
                 .at("params")
                 .list_value()
                 .values(5)
                 .string_value()
                 .empty(),
            "different operator inherited trace");
    }
    check(inferences == 4, "same-pool alias regenerated inference");
    // A long valid capture exceeded the old 64 MiB disk/restore budget.
    for(const auto &scope : {"stratum+tcp://s1.keryxpool.com:4401",
                            "stratum+tcp://krx.suprnova.cc:4404",
                            "stratum+tcp://communistpool.com:7773",
                            "stratum+ssl://nodvexa.eu:5555",
                            "stratum+ssl://krx.cryo-pool.com:5555"}) {
      unsigned generated=0;
      const auto large_infer=[&](auto prompt,auto tokens,const auto &hash, auto prompt_len) {
        ++generated;
        auto capture=infer(prompt,tokens,hash,prompt_len);
        capture.record.resize((64U<<20)+1,0x5a);
        return capture;
      };
      const auto large_open=[](auto capture,const auto &,const auto &,const auto &,auto,auto) {
        check(capture.size()==(64U<<20)+1 && capture.back()==0x5a,"large durable capture changed");
        return std::vector<std::uint8_t>{1};
      };
      const auto dir=root/"large-records";
      { ai::PoolAiService svc(dir,model,large_infer,large_open);svc.handle(scope,"synthetic",wire); }
      ai::PoolAiService restored(dir,model,large_infer,large_open);
      restored.handle(scope,"synthetic",wire);
      check(generated==1,"large record regenerated after restart");
      const auto result=parse(restored.handle(scope,"synthetic",opening));
      check(result.fields().at("params").list_value().values(5).string_value().empty(),"large opening recovery failed");
    }
    // A corrupt durable record is retained and cannot trigger regeneration.
    for (auto &dir : std::filesystem::directory_iterator(root))
      for (auto &entry : std::filesystem::directory_iterator(dir.path()))
        if (entry.path().extension() == ".trace") {
          std::fstream f(entry.path(),
                         std::ios::binary | std::ios::in | std::ios::out);
          f.put('X');
          break;
        }
    refused = false;
    try {
      restarted.handle("pool-A", "synthetic", wire);
    } catch (...) {
      refused = true;
    }
    check(refused && inferences == 9, "corrupt record regenerated response");
    // Test compressed private prompt decompression (\x00KZ\x01 + DEFLATE)
    {
      const std::string text = "Hello compressed prompt world from pool AI!";
      z_stream strm{};
      deflateInit2(&strm, Z_BEST_COMPRESSION, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
      strm.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(text.data()));
      strm.avail_in = static_cast<uInt>(text.size());
      std::string comp = std::string("\x00KZ\x01", 4);
      char zbuf[1024];
      int zret = Z_OK;
      while (zret == Z_OK) {
        strm.next_out = reinterpret_cast<Bytef *>(zbuf);
        strm.avail_out = sizeof(zbuf);
        zret = deflate(&strm, Z_FINISH);
        comp.append(zbuf, sizeof(zbuf) - strm.avail_out);
      }
      deflateEnd(&strm);

      std::string comp_b64(4 * ((comp.size() + 2) / 3), '\0');
      EVP_EncodeBlock(reinterpret_cast<unsigned char *>(comp_b64.data()),
                      reinterpret_cast<const unsigned char *>(comp.data()),
                      static_cast<int>(comp.size()));

      std::string comp_req(64, '9');
      const auto comp_wire =
          "{\"method\":\"mining.ai_request\",\"params\":[\"" + comp_req + "\",\"" +
          comp_req + "\",\"" + comp_req + "\",\"" + std::string(64, '3') +
          "\",\"" + comp_b64 + "\",16,\"18446744073709551615\",{\"trace\":{\"tier\":0,"
          "\"prompt_len\":" + std::to_string(text.size()) + ",\"chain\":true,\"attention\":true}}]}";

      bool comp_infer_called = false;
      std::size_t expected_prompt_len = text.size();
      auto comp_infer = [&](std::string_view prompt, std::uint32_t tokens, const auto &, std::uint32_t prompt_len) {
        check(prompt_len == expected_prompt_len, "original opened length lost");
        comp_infer_called = true;
        check(prompt == text, "compressed prompt did not inflate to original text");
        check(tokens == 16, "tokens mismatch");
        ai::PoolAiService::Capture c;
        c.answer.answer = "OK_COMPRESSED";
        c.answer.sealed_plaintext = {9, 9, 9};
        c.answer.commitment.fill(0);
        c.answer.commitment[33] = 1;
        c.record = {1, 2, 3};
        return c;
      };
      ai::PoolAiService comp_svc(root / "comp", model, comp_infer, open);
      auto comp_res = comp_svc.handle("pool-A", "synthetic", comp_wire);
      check(comp_infer_called, "compressed prompt infer was not called");
      check(!comp_res.empty(), "empty compressed response");
      auto implicit_wire = comp_wire;
      const auto field = "\"prompt_len\":" + std::to_string(text.size()) + ",";
      implicit_wire.erase(implicit_wire.find(field), field.size());
      expected_prompt_len = comp.size();
      comp_infer_called = false;
      comp_svc.handle("pool-A", "implicit-length-worker", implicit_wire);
      check(comp_infer_called, "missing prompt_len did not reach inference");
    }
    test_h18(root / "h18");
    std::cout << "POOL_AI_SERVICE=PASS h18_decision=true nul_exact=true durable_restart=true "
                 "interrupted_publication_recovered=true "
                 "duplicate_no_regen=true response_immutable=true "
                 "pool_isolation=true attention_phase=true "
                 "corruption_fail_closed=true mainnet_transactions=0\n";
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "POOL_AI_SERVICE=FAIL " << e.what() << '\n';
    return 1;
  }
}
