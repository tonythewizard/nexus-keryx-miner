#include "keryx/nexus/replay_boundary.hpp"
#include "keryx/nexus/trace_capture.hpp"
#include <algorithm>
#include <bit>
#include <cmath>
#include <cstring>
#include <stdexcept>

namespace keryx::nexus::opoi::detail {
namespace {
constexpr std::size_t trace_cap = 64U << 20;
constexpr std::size_t trace_host_cap = 512U << 20;
constexpr std::size_t replay_cap = 4U << 20;
void require(bool valid, const char *message) {
  if (!valid) throw std::invalid_argument(message);
}
void text_bound(std::string_view text) {
  require(text.size() <= 3U * (1U << 20) + 4096, "Invalid traced prompt bounds");
}
}
TraceCapture::TraceCapture(TraceApi api, void *model, std::uint32_t context, std::uint32_t context_floor)
    : api_(api), model_(model), context_(context), allocated_context_(context), context_floor_(context_floor) {
  require(model && context && context <= 32768 && api.configure && api.leaf_count &&
          (api.generate || api.generate_n) && api.read && api.replay && context_floor<=context, "Incomplete ABI6 trace runtime");
}
void TraceCapture::use_task_context() {
  require((api_.abi==8 || api_.abi==9 || api_.abi==16) && api_.context_acquire,"Task context requires ABI8/9 context acquisition");
  if (!context_full_ && allocated_context_) return;
  const int got=api_.context_acquire(model_,64);
  allocated_context_=got>0 ? static_cast<std::uint32_t>(got) : 0;
  context_full_=false;
  if(got<=0) fail("task context acquisition",got);
}
bool TraceCapture::compute_headroom() const {
  if(!api_.memory_info) return true;
  std::size_t free=0,total=0;
  const auto rc=api_.memory_info(&free,&total);
  if(rc) fail("CUDA compute headroom query",rc);
  return free>=(256U<<20);
}
void TraceCapture::clear_allocation_error() {
  if(!api_.clear_allocation_error) return;
  const auto error=api_.clear_allocation_error();
  // cudaErrorMemoryAllocation=2 is recoverable. Never suppress a poisoned
  // context (illegal address, device lost, etc.) and continue mining.
  if(error!=0 && error!=2) fail("unrecoverable CUDA allocation error",error);
}
void TraceCapture::ensure_full_context(std::size_t minimum_positions) {
  require(minimum_positions<=context_,"Replay exceeds configured context");
  if(context_full_ && allocated_context_>=std::max<std::size_t>(1,minimum_positions)) return;
  require((api_.abi==8 || api_.abi==9 || api_.abi==16) && api_.context_acquire,"Full context requires ABI8/9 context acquisition");
  // Keep the stock microbatch and proof geometry. Only shrink the KV context
  // when allocation fails; a replay must still fit every committed position.
  const auto floor=std::min(context_,std::max<std::uint32_t>(
      context_floor_ ? context_floor_ : 1024U,static_cast<std::uint32_t>(minimum_positions)));
  auto requested=std::max(floor,fitted_context_ ? fitted_context_ : context_);
  int got=-1;
  for(;;) {
    got=api_.context_acquire(model_,static_cast<int>(requested));
    if(got<=0) clear_allocation_error();
    if(got>0 || requested==floor) break;
    requested=std::max(floor,requested/2);
  }
  allocated_context_=got>0 ? static_cast<std::uint32_t>(got) : 0;
  context_full_=got>0;
  if(got<=0) fail("full context acquisition",got);
  require(allocated_context_>=minimum_positions,"Allocated context is smaller than replay demand");
  fitted_context_=allocated_context_;
}
void TraceCapture::ensure_context_for(std::size_t positions) {
  require(positions && positions<=context_,"Invalid replay context demand");
  if(allocated_context_>=positions) return;
  if(positions<=64 && (api_.abi==8 || api_.abi==9 || api_.abi==16) && api_.context_acquire) {
    const int got=api_.context_acquire(model_,64);
    allocated_context_=got>0 ? static_cast<std::uint32_t>(got) : 0;
    context_full_=false;
    if(allocated_context_>=positions) return;
  }
  ensure_full_context(positions);
  require(allocated_context_>=positions,"Allocated context is smaller than replay demand");
}
[[noreturn]] void TraceCapture::fail(const char *operation, int code) const {
  std::string err;
  if (api_.error) {
    const char *msg = api_.error();
    if (msg && *msg) err = std::string(": ") + msg;
  }
  throw std::runtime_error("ABI" + std::to_string(api_.abi) + " " + operation + " failed (" + std::to_string(code) + ")" + err);
}
std::uint32_t TraceCapture::configure(std::span<const std::uint8_t> manifest, std::uint32_t positions, std::uint32_t expected_leaves) {
  require(!manifest.empty() && manifest.size() <= (1U << 20) && positions && positions <= context_,
          "Invalid trace manifest or position limit");
  const auto host_cap = api_.abi == 16 ? std::size_t(640U << 20) : trace_host_cap;
  const bool chain=manifest.size()>=16 && std::memcmp(manifest.data(),"KXMANIF2",8)==0;
  require(manifest.size()>=16 && (std::memcmp(manifest.data(),"KXMANIF1",8)==0 ||
          (chain && (api_.abi==8 || api_.abi==9 || api_.abi==16) && expected_leaves)), "Unsupported trace manifest/runtime contract");
  std::uint32_t products = 0;
  for (unsigned i = 0; i < 4; ++i) products |= std::uint32_t(manifest[12 + i]) << (8 * i);
  require(products && products <= 4096 && (std::size_t(products) * 2 + 1) <= host_cap / 32 / positions,
          "Trace manifest exceeds capture memory budget");
  if (!chain) { require(!expected_leaves || expected_leaves==2*products+1,"Stage-1 leaf contract mismatch");expected_leaves=2*products+1; }
  require(expected_leaves>=2*products+1 && expected_leaves<=host_cap/32/positions,"Stage-2 capture exceeds bounded memory");
  leaves_ = positions_ = 0; // Any failed reconfiguration invalidates the prior session.
  const auto rc = api_.configure(model_, manifest.data(), manifest.size(), static_cast<int>(positions));
  if (rc) fail("configure", rc);
  const auto leaves = api_.leaf_count(model_);
  require(leaves > 0 && static_cast<std::size_t>(leaves) <= host_cap / 32 / positions,
          "Trace capture exceeds bounded host memory");
  require(static_cast<std::uint32_t>(leaves) == expected_leaves, "ABI6 leaf count does not match manifest");
  leaves_ = static_cast<std::uint32_t>(leaves);
  positions_ = positions;
  return leaves_;
}
TracedGeneration TraceCapture::generate(std::string_view prompt, const TracePrefix *prefix,
    std::uint32_t max_tokens, std::uint32_t min_prompt, std::uint32_t answer_bytes_per_position) {
  require(leaves_ && positions_ && sequence_ready_, "Trace capture not configured");
  text_bound(prompt);
  require(!prompt.empty() && max_tokens && max_tokens <= 4096 && min_prompt <= positions_ &&
          answer_bytes_per_position <= (64U << 10), "Invalid traced generation bounds");
  if (prefix) {
    text_bound(prefix->rest);
    require(!prefix->tokens.empty() && prefix->tokens.size() <= context_ && prefix->head_tokens <= context_ &&
            std::all_of(prefix->tokens.begin(), prefix->tokens.end(), [](auto n) { return n >= 0; }),
            "Invalid request-bound prefix");
  }
  const std::string owned(prompt), rest(prefix ? prefix->rest : std::string_view{});
  if(!api_.generate_n)
    require(owned.find('\0')==std::string::npos&&rest.find('\0')==std::string::npos,
            "NUL prompt requires a length-aware inference runtime");
  ensure_full_context();
  std::vector<char> output(64U << 10);
  TracedGeneration result;
  result.tokens.resize(context_);
  int n_prompt = 0, n_fed = 0;
  const auto *ids=prefix?prefix->tokens.data():nullptr;
  const auto count=prefix?static_cast<int>(prefix->tokens.size()):0;
  const auto head=prefix?static_cast<int>(prefix->head_tokens):0;
  const int n=api_.generate_n ?
      api_.generate_n(model_,owned.data(),owned.size(),ids,count,head,rest.data(),rest.size(),
          static_cast<int>(max_tokens),output.data(),static_cast<int>(output.size()),result.tokens.data(),
          static_cast<int>(result.tokens.size()),&n_prompt,&n_fed,static_cast<int>(min_prompt),
          static_cast<int>(answer_bytes_per_position)) :
      api_.generate(model_,owned.c_str(),ids,count,head,rest.c_str(),static_cast<int>(max_tokens),
          output.data(),static_cast<int>(output.size()),result.tokens.data(),static_cast<int>(result.tokens.size()),
          &n_prompt,&n_fed,static_cast<int>(min_prompt),static_cast<int>(answer_bytes_per_position));
  if (n < 0) {
    const char *error = n == -2 && api_.error ? api_.error() : nullptr;
    if (error && std::string_view(error).find("prompt tokens do not fit") != std::string_view::npos)
      throw TraceContextOverflow(error);
    fail("generate", n);
  }
  require(n > 0 && static_cast<std::size_t>(n) < output.size() && n_prompt > 0 && n_fed >= n_prompt &&
          static_cast<std::uint32_t>(n_fed) <= positions_ && static_cast<std::uint32_t>(n_fed) <= allocated_context_,
          "Invalid ABI6 generation dimensions");
  result.text.assign(output.data(), static_cast<std::size_t>(n));
  result.tokens.resize(static_cast<std::size_t>(n_fed));
  require(std::all_of(result.tokens.begin(), result.tokens.end(), [](auto n) { return n >= 0; }),
          "Invalid captured token");
  result.prompt_positions = static_cast<std::uint32_t>(n_prompt);
  result.leaves.resize(static_cast<std::size_t>(n_fed) * leaves_);
  result.ubatch.resize(static_cast<std::size_t>(n_fed));
  std::uint32_t n_pos = 0;
  const auto rc = api_.read(model_, reinterpret_cast<std::uint8_t *>(result.leaves.data()),
      result.leaves.size() * 32, result.ubatch.data(), result.ubatch.size(), &n_pos);
  if (rc) fail("read", rc);
  require(n_pos == static_cast<std::uint32_t>(n_fed) &&
          std::all_of(result.ubatch.begin(), result.ubatch.end(), [&](auto n) { return n > 0 && n <= allocated_context_; }),
          "Incomplete ABI6 trace: token and position coverage differ");
  read_sequence(result);
  return result;
}
std::pair<std::vector<std::uint8_t>, std::vector<std::uint8_t>> TraceCapture::replay(
    const TracedGeneration &capture, std::uint32_t position, std::uint32_t leaf_x, std::uint32_t leaf_y) {
  require(leaves_ && capture.prompt_positions && capture.prompt_positions <= capture.tokens.size() &&
          capture.tokens.size() <= positions_ && position < capture.tokens.size() &&
          capture.ubatch.size() == capture.tokens.size() && capture.leaves.size() == capture.tokens.size() * leaves_ &&
          leaf_x < leaves_ && leaf_y < leaves_ &&
          std::all_of(capture.tokens.begin(), capture.tokens.end(), [](auto n) { return n >= 0; }),
          "Invalid ABI6 replay bounds");
  std::pair<std::vector<std::uint8_t>, std::vector<std::uint8_t>> result;
  ensure_context_for(capture.tokens.size());
  result.first.resize(replay_cap); result.second.resize(replay_cap);
  std::uint32_t nx = 0, ny = 0;
  const auto rc = api_.replay(model_, capture.tokens.data(), static_cast<int>(capture.tokens.size()),
      static_cast<int>(capture.prompt_positions), position, leaf_x, leaf_y, result.first.data(), result.first.size(),
      result.second.data(), result.second.size(), &nx, &ny);
  if (rc) fail("replay", rc);
  require(nx && ny && nx <= replay_cap && ny <= replay_cap, "Invalid ABI6 replay sizes");
  result.first.resize(nx); result.second.resize(ny);
  return result;
}
TracedGeneration TraceCapture::trace_tokens(std::span<const std::int32_t> tokens) {
  require((api_.abi==8 || api_.abi==9 || api_.abi==16) && api_.trace_tokens && leaves_ && positions_ && sequence_ready_,"Token trace requires ABI8/9");
  require(!tokens.empty() && tokens.size()<=positions_ &&
          std::all_of(tokens.begin(),tokens.end(),[](auto n){return n>=0;}),"Invalid token trace bounds");
  ensure_context_for(tokens.size());
  const auto rc=api_.trace_tokens(model_,tokens.data(),static_cast<int>(tokens.size()));
  if(rc)fail("trace_tokens",rc);
  TracedGeneration result;result.tokens.assign(tokens.begin(),tokens.end());result.prompt_positions=tokens.size();
  result.leaves.resize(tokens.size()*leaves_);result.ubatch.resize(tokens.size());std::uint32_t n=0;
  const auto read=api_.read(model_,reinterpret_cast<std::uint8_t*>(result.leaves.data()),result.leaves.size()*32,
                            result.ubatch.data(),result.ubatch.size(),&n);
  if(read)fail("trace_tokens_read",read);
  require(n==tokens.size() && std::all_of(result.ubatch.begin(),result.ubatch.end(),[&](auto x){return x>0 && x<=allocated_context_;}),"Incomplete token trace");
  read_sequence(result);
  return result;
}
KevDecisionTrace TraceCapture::trace_kev(
    std::span<const std::int32_t> tokens, std::size_t options) {
  constexpr std::int32_t marker = 248050;
  constexpr std::int32_t pointer = 248062;
  require(api_.abi == 16 && api_.decision_rows && sequence_leaves_,
          "Kev-4B decision requires ABI16 with sequence tracing");
  require(!tokens.empty() && tokens.size() <= positions_ && tokens.back() == pointer &&
              options > 0 && options <= 255,
          "Invalid Kev-4B decision prompt");
  std::vector<std::uint32_t> expected;
  expected.reserve(options + 1);
  for (std::size_t i = 0; i + 1 < tokens.size(); ++i) {
    if (tokens[i] == marker) expected.push_back(static_cast<std::uint32_t>(i));
  }
  require(expected.size() == options, "Kev-4B marker count differs from request");
  expected.push_back(static_cast<std::uint32_t>(tokens.size() - 1));

  ensure_full_context(tokens.size() + 16);
  auto capture = trace_tokens(tokens);
  require(capture.sequence_roots.has_value(), "Kev-4B sequence trace missing");
  const auto capacity = static_cast<int>(expected.size());
  std::vector<std::uint32_t> positions(expected.size());
  std::vector<float> rows(expected.size() * 512);
  int count = 0;
  const auto width = api_.decision_rows(model_, positions.data(), capacity, rows.data(),
                                      rows.size(), &count);
  require(width == 512 && count == capacity && positions == expected,
          "Kev-4B decision rows differ from traced prompt");
  require(std::all_of(rows.begin(), rows.end(), [](float value) { return std::isfinite(value); }),
          "Kev-4B decision head returned a non-finite value");
  std::vector<std::array<float, 512>> head_rows(positions.size());
  for (std::size_t i = 0; i < head_rows.size(); ++i)
    std::copy_n(rows.data() + i * 512, 512, head_rows[i].begin());
  // Same ordered binary64 accumulation as the verifier's decision::score.
  // Products of two binary32 values are exact in binary64, and sqrt(256) is 16.
  std::vector<std::uint8_t> answer{'K', 'X', 'D', 'A', static_cast<std::uint8_t>(options)};
  answer.reserve(5 + options * 8);
  const auto append_word = [&](std::uint32_t word) {
    for (unsigned byte = 0; byte < 4; ++byte)
      answer.push_back(static_cast<std::uint8_t>(word >> (8 * byte)));
  };
  for (std::size_t option = 0; option < options; ++option)
    append_word(positions[option]);
  for (std::size_t option = 0; option < options; ++option) {
    double sum = 0;
    for (std::size_t component = 0; component < 256; ++component)
      sum += static_cast<double>(head_rows.back()[component]) *
             static_cast<double>(head_rows[option][256 + component]);
    const auto score = static_cast<float>(sum / 16);
    require(std::isfinite(score), "Kev-4B decision score exceeds binary32 range");
    append_word(std::bit_cast<std::uint32_t>(score));
  }
  return {std::move(capture), std::move(positions), std::move(head_rows), std::move(answer)};
}

KevDecisionTrace TraceCapture::trace_kev_plan(std::span<const std::uint8_t> plan) {
  const auto read_word = [](std::span<const std::uint8_t, 4> bytes) {
    std::uint32_t result = 0;
    for (unsigned i = 0; i < bytes.size(); ++i)
      result |= static_cast<std::uint32_t>(bytes[i]) << (8 * i);
    return result;
  };
  require(api_.abi == 16 && api_.tokenize && positions_, "Kev-4B tokenizer unavailable");
  require(plan.size() >= 5 && plan.size() <= (1U << 20) + (16U << 10) &&
              std::memcmp(plan.data(), "NXKP", 4) == 0 && plan[4] > 0,
          "Invalid Kev-4B decision plan");
  const auto options = plan[4];
  plan = plan.subspan(5);
  std::vector<std::int32_t> tokens;
  std::vector<std::int32_t> scratch(positions_);
  bool prefix_seen = false;
  std::size_t segments = 0;
  while (!plan.empty()) {
    require(plan.size() >= 5 && ++segments <= 7U + 3U * options, "Invalid decision plan segment");
    const auto kind = plan[0];
    const auto size = read_word(plan.subspan<1, 4>());
    plan = plan.subspan(5);
    require(size <= plan.size(), "Truncated decision plan segment");
    const auto bytes = plan.first(size);
    plan = plan.subspan(size);
    if (kind == 2) {
      require(!prefix_seen && tokens.size() == 1 && size == 128 && positions_ >= 33,
              "Invalid Kev-4B request prefix");
      for (std::size_t offset = 0; offset < size; offset += 4)
        tokens.push_back(std::bit_cast<std::int32_t>(
            read_word(std::span<const std::uint8_t, 4>(bytes.data() + offset, 4))));
      prefix_seen = true;
      continue;
    }
    require(kind <= 1, "Unknown decision plan segment");
    if (kind == 0 && bytes.empty()) continue;
    const auto capacity = static_cast<int>(positions_ - tokens.size());
    const auto n = api_.tokenize(model_, reinterpret_cast<const char *>(bytes.data()),
                                 static_cast<int>(bytes.size()), kind, scratch.data(), capacity);
    require(n >= 0 && n <= capacity && (kind == 0 || n == 1),
            "Kev-4B segment does not fit its token contract");
    tokens.insert(tokens.end(), scratch.begin(), scratch.begin() + n);
  }
  require(prefix_seen && segments == 7U + 3U * options, "Incomplete Kev-4B decision plan");
  return trace_kev(tokens, options);
}

std::vector<std::vector<std::uint8_t>> TraceCapture::replay_multi(const TracedGeneration &capture,
    std::span<const std::pair<std::uint32_t,std::uint32_t>> caps,std::uint32_t slot) {
  require((api_.abi==8 || api_.abi==9 || api_.abi==16) && api_.replay_multi && leaves_ && capture.prompt_positions &&
          capture.prompt_positions<=capture.tokens.size() && capture.tokens.size()<=positions_ &&
          capture.ubatch.size()==capture.tokens.size() && capture.leaves.size()==capture.tokens.size()*leaves_ &&
          std::all_of(capture.tokens.begin(),capture.tokens.end(),[](auto x){return x>=0;}),"Invalid ABI8 replay capture");
  require(!caps.empty() && caps.size()<=32 && slot && slot<=replay_cap && slot%4==0 &&
          caps.size()<=trace_cap/slot,"Invalid ABI8 capture budget");
  std::vector<std::uint32_t> positions,leaves,lens(caps.size());
  for(auto [pos,leaf]:caps){require(pos<capture.tokens.size() && leaf<leaves_,"Invalid ABI8 replay point");positions.push_back(pos);leaves.push_back(leaf);}
  std::vector<std::uint8_t> bytes(caps.size()*slot);
  ensure_context_for(capture.tokens.size());
  ::keryx::nexus::ai::OpeningReplayBoundary::checkpoint();
  const auto rc=api_.replay_multi(model_,capture.tokens.data(),static_cast<int>(capture.tokens.size()),
      capture.prompt_positions,positions.data(),leaves.data(),caps.size(),slot,bytes.data(),bytes.size(),lens.data());
  if(rc)fail("replay_multi",rc);
  ::keryx::nexus::ai::OpeningReplayBoundary::checkpoint();
  std::vector<std::vector<std::uint8_t>> result;result.reserve(caps.size());
  for(std::size_t i=0;i<caps.size();++i){require(lens[i] && lens[i]<=slot && lens[i]%4==0,"Invalid ABI8 replay size");result.emplace_back(bytes.begin()+i*slot,bytes.begin()+i*slot+lens[i]);}
  return result;
}
std::uint32_t TraceCapture::configure_sequence(std::span<const SequenceLayer> layers,
    std::uint32_t n_attn,std::uint32_t n_recur,std::uint32_t heads,std::uint32_t interval,std::uint32_t minimum_positions) {
  require((api_.abi==9 || api_.abi==16) && api_.seq_configure && api_.seq_roots && api_.seq_replay,
          "Sequence capture requires complete ABI9");
  if(layers.empty()) {
    require(!n_attn && !n_recur && !heads && !interval,"Invalid sequence disable contract");
  } else {
    require(n_attn<=512 && n_recur<=512 && layers.size()==std::size_t(n_attn)+n_recur &&
            layers.size()<=512 && heads && heads<=256 && interval && interval<=context_,
            "Invalid sequence layout dimensions");
    std::vector<bool> seen_layer(512),seen_attn(n_attn),seen_recur(n_recur);
    for(const auto &row:layers) {
      const auto [layer,kind,slot,h,dim]=row;
      require(layer<512 && !seen_layer[layer] && kind>=1 && kind<=4 && h && h<=heads &&
              dim && dim<=4096 && dim%32==0,"Invalid sequence layer");
      seen_layer[layer]=true;
      auto &slots=kind<=2 ? seen_attn : seen_recur;
      require(slot<slots.size() && !slots[slot],"Duplicate or invalid sequence slot");slots[slot]=true;
    }
  }
  sequence_leaves_=0;sequence_ready_=false;
  // Configuration is independent of the positional trace and survives reconfiguration.
  if(!layers.empty()) ensure_full_context(minimum_positions);
  std::vector<std::uint32_t> flat;flat.reserve(layers.size()*5);
  for(const auto &row:layers)flat.insert(flat.end(),row.begin(),row.end());
  auto configure=[&]{return api_.seq_configure(model_,flat.data(),static_cast<std::uint32_t>(layers.size()),n_attn,n_recur,heads,interval);};
  int rc=configure();
  const auto floor=std::min(context_,std::max(context_floor_ ? context_floor_ : 1024U,minimum_positions));
  if(rc==-3) clear_allocation_error();
  while(!layers.empty() && allocated_context_>floor && (rc==-3 || (rc==0 && !compute_headroom()))) {
    if(rc==0) {
      const auto released=api_.seq_configure(model_,nullptr,0,0,0,0,0);
      if(released) fail("sequence release for context fit",released);
    }
    const auto previous=allocated_context_;
    fitted_context_=std::max(floor,allocated_context_/2);
    context_full_=false;
    ensure_full_context(minimum_positions);
    rc=configure();
    if(rc==-3) clear_allocation_error();
    if(allocated_context_>=previous) break;
  }
  if(rc)fail("sequence configure",rc);
  if(!layers.empty() && !compute_headroom())
    throw std::runtime_error("Insufficient CUDA compute headroom after context fitting; inference deferred");
  sequence_leaves_=layers.empty() ? 0 : 2*heads*(n_attn+n_recur)+heads*n_attn;
  sequence_ready_=true;
  return sequence_leaves_;
}
void TraceCapture::read_sequence(TracedGeneration &capture) {
  if(!sequence_leaves_)return;
  std::vector<std::array<std::uint8_t,32>> roots(sequence_leaves_);std::uint32_t n=0;
  const int rc=api_.seq_roots(model_,reinterpret_cast<std::uint8_t*>(roots.data()),roots.size()*32,&n);
  if(rc)fail("sequence roots",rc);
  require(n==sequence_leaves_,"Incomplete sequence root coverage");
  capture.sequence_roots=std::move(roots);
}
std::vector<SequenceCapture> TraceCapture::replay_sequence(const TracedGeneration &capture,
    std::span<const SequenceSpan> spans,std::uint32_t max_chunks) {
  require((api_.abi==9 || api_.abi==16) && api_.seq_replay && sequence_leaves_ && leaves_ &&
          capture.prompt_positions && capture.prompt_positions<=capture.tokens.size() &&
          capture.tokens.size()<=positions_ && capture.ubatch.size()==capture.tokens.size() &&
          capture.leaves.size()==capture.tokens.size()*leaves_ && capture.sequence_roots &&
          capture.sequence_roots->size()==sequence_leaves_ &&
          std::all_of(capture.tokens.begin(),capture.tokens.end(),[](auto t){return t>=0;}),
          "Invalid sequenced replay capture");
  require(!spans.empty() && spans.size()<=32 && max_chunks && max_chunks<=65536,
          "Invalid sequence replay budget");
  const std::size_t cv_count=spans.size()*max_chunks;
  // Reserve half the budget for the returned vectors while raw buffers are alive.
  require(cv_count<=trace_cap/64,"Sequence CV budget exceeded");
  std::vector<std::uint32_t> streams,n_cvs(spans.size());
  std::vector<std::uint64_t> lo,hi,lens(spans.size());std::size_t total=0;
  for(const auto &span:spans) {
    require(span.leaf<sequence_leaves_ && span.lo<span.hi && span.hi<=std::uint64_t(max_chunks)*1024 &&
            span.hi-span.lo<=trace_cap-total,"Invalid sequence replay span");
    total+=span.hi-span.lo;streams.push_back(span.leaf);lo.push_back(span.lo);hi.push_back(span.hi);
  }
  require(total<=trace_cap/2-cv_count*32,"Combined sequence replay budget exceeded");
  std::vector<std::uint8_t> bytes(total);
  std::vector<std::array<std::uint8_t,32>> cvs(cv_count);
  ensure_full_context();
  require(allocated_context_>=capture.tokens.size(),"Allocated context is smaller than sequence replay demand");
  ::keryx::nexus::ai::OpeningReplayBoundary::checkpoint();
  const int rc=api_.seq_replay(model_,capture.tokens.data(),static_cast<int>(capture.tokens.size()),static_cast<int>(capture.prompt_positions),
      streams.data(),lo.data(),hi.data(),static_cast<std::uint32_t>(spans.size()),max_chunks,bytes.data(),bytes.size(),lens.data(),
      reinterpret_cast<std::uint8_t*>(cvs.data()),cvs.size()*32,n_cvs.data());
  if(rc)fail("sequence replay",rc);
  ::keryx::nexus::ai::OpeningReplayBoundary::checkpoint();
  std::vector<SequenceCapture> result;result.reserve(spans.size());std::size_t bo=0,co=0;
  for(std::size_t i=0;i<spans.size();++i) {
    // ABI16 omits chaining values for a complete one-chunk leaf. The
    // opening verifier hashes those bytes directly against its commitment.
    const bool whole_single_chunk = api_.abi == 16 && lo[i] == 0 && hi[i] <= 1024 && n_cvs[i] == 0;
    require(lens[i]==hi[i]-lo[i] && lens[i]<=bytes.size()-bo &&
            n_cvs[i]<=max_chunks && n_cvs[i]<=cvs.size()-co &&
            (whole_single_chunk || n_cvs[i]>=(hi[i]+1023)/1024),
            "Invalid sequence replay output dimensions");
    result.push_back({{bytes.data()+bo,bytes.data()+bo+lens[i]}, {cvs.data()+co,cvs.data()+co+n_cvs[i]}});
    bo+=lens[i];co+=n_cvs[i];
  }
  require(bo==bytes.size(),"Incomplete sequence replay bytes");
  return result;
}
} // namespace keryx::nexus::opoi::detail
