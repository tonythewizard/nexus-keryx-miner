#include "keryx/nexus/trace_capture.hpp"
#include <cstring>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <source_location>
using namespace keryx::nexus::opoi;
namespace {
int mode=0,seq_calls=0,replay_calls=0,context_calls=0;
void check(bool v, std::source_location loc = std::source_location::current()){if(!v)throw std::runtime_error("ABI9 sequence assertion failed at line "+std::to_string(loc.line()));}
template<class F>void reject(F f){bool threw=false;try{f();}catch(const std::exception&){threw=true;}check(threw);}
int configure(void*,const void*,std::size_t,int){return 0;}
int count(void*){return 7;}
int generate(void*,const char*,const std::int32_t*,int,int,const char*,int,char *out,int,std::int32_t *tokens,int,int *prompt,int *fed,int,int){
 if(mode==9)return -2;
 std::memcpy(out,"OK",2);tokens[0]=2;tokens[1]=3;*prompt=1;*fed=2;return 2;
}
int read(void*,std::uint8_t *out,std::size_t,std::uint32_t *batch,std::size_t,std::uint32_t *n){std::memset(out,1,2*7*32);batch[0]=batch[1]=1;*n=2;return 0;}
int replay(void*,const std::int32_t*,int,int,std::uint32_t,std::uint32_t,std::uint32_t,std::uint8_t*,std::size_t,std::uint8_t*,std::size_t,std::uint32_t*,std::uint32_t*){return -1;}
int trace(void*,const std::int32_t*,int){return 0;}
int acquire(void*,int n){++context_calls;return n;}
int seq_config(void*,const std::uint32_t *layers,std::uint32_t n,std::uint32_t a,std::uint32_t r,std::uint32_t h,std::uint32_t iv){
 ++seq_calls;if(n){check(n==2&&a==1&&r==1&&h==2&&iv==32);check(layers[0]==0&&layers[1]==1&&layers[5]==1&&layers[6]==3);}return mode==1?-1:0;
}
int roots(void*,std::uint8_t *out,std::size_t cap,std::uint32_t *n){check(cap==10*32);std::memset(out,0x21,cap);*n=mode==2?8:mode==3?11:10;return mode==4?-4:0;}
int seq_replay(void*,const std::int32_t *tok,int nt,int np,const std::uint32_t *stream,
 const std::uint64_t *lo,const std::uint64_t *hi,std::uint32_t n,std::uint32_t chunks,
 std::uint8_t *bytes,std::size_t cap,std::uint64_t *lens,std::uint8_t *cvs,std::size_t cv_cap,std::uint32_t *nc){
 ++replay_calls;check(nt==2&&np==2&&tok[0]==2&&n==2&&chunks==4&&cap==8&&cv_cap==256);
 check(stream[0]==0&&stream[1]==9&&lo[0]==1&&hi[1]==8);
 for(unsigned i=0;i<cap;++i)bytes[i]=i;
 std::memset(cvs,0x11,32);std::memset(cvs+32,0x22,64);
 lens[0]=mode==5?5:4;lens[1]=4;nc[0]=mode==6?5:mode==7?0:1;nc[1]=2;
 return mode==8?-1:0;
}
}
int main(){try{
 detail::TraceApi api{configure,count,generate,read,replay,nullptr};api.abi=9;api.trace_tokens=trace;api.context_acquire=acquire;
 api.seq_configure=seq_config;api.seq_roots=roots;api.seq_replay=seq_replay;
 std::array<std::uint8_t,16> manifest{};std::memcpy(manifest.data(),"KXMANIF2",8);manifest[12]=1;
 const std::array<SequenceLayer,2> layout{{{0,1,0,2,32},{1,3,0,2,32}}};
 const std::array<std::int32_t,2> tokens{2,3};const std::array<SequenceSpan,2> spans{{{0,1,5},{9,4,8}}};
 detail::TraceCapture cap(api,&mode,8192);cap.configure(manifest,128,7);
 auto no_seq=cap.trace_tokens(tokens);check(!no_seq.sequence_roots);
 reject([&]{cap.replay_sequence(no_seq,spans,4);});
 auto bad=layout;bad[1][0]=0;reject([&]{cap.configure_sequence(bad,1,1,2,32);});
 bad=layout;bad[1][1]=1;reject([&]{cap.configure_sequence(bad,1,1,2,32);});
 bad=layout;bad[1][4]=33;reject([&]{cap.configure_sequence(bad,1,1,2,32);});
 reject([&]{cap.configure_sequence(layout,512,512,256,32);});check(seq_calls==0);
 check(cap.configure_sequence(layout,1,1,2,32)==10);
 auto generated=cap.generate("hello",nullptr,1,0,0);check(generated.text=="OK"&&generated.sequence_roots&&generated.sequence_roots->size()==10);
 auto captured=cap.trace_tokens(tokens);check(captured.sequence_roots&&captured.sequence_roots->size()==10);
 auto result=cap.replay_sequence(captured,spans,4);
 check(result.size()==2&&result[0].bytes==std::vector<std::uint8_t>({0,1,2,3})&&result[1].bytes[0]==4);
 check(result[0].chunk_cvs.size()==1&&result[1].chunk_cvs.size()==2&&result[1].chunk_cvs[0][0]==0x22);
 const auto before=replay_calls;
 auto wrong=captured;wrong.sequence_roots.reset();reject([&]{cap.replay_sequence(wrong,spans,4);});
 wrong=captured;wrong.tokens[0]=-1;reject([&]{cap.replay_sequence(wrong,spans,4);});
 reject([&]{cap.replay_sequence(captured,{},4);});reject([&]{cap.replay_sequence(captured,spans,0);});
 for(auto span:std::array<SequenceSpan,4>{{{10,0,4},{0,4,3},{0,0,~std::uint64_t(0)},{0,4,4}}})
  reject([&]{cap.replay_sequence(captured,std::span(&span,1),4);});
 check(replay_calls==before);
 for(mode=2;mode<=4;++mode){reject([&]{cap.trace_tokens(tokens);});reject([&]{cap.generate("hello",nullptr,1,0,0);});}
 for(mode=5;mode<=8;++mode)reject([&]{cap.replay_sequence(captured,spans,4);});
 mode=1;reject([&]{cap.configure_sequence(layout,1,1,2,32);});
 reject([&]{cap.replay_sequence(captured,spans,4);});reject([&]{cap.trace_tokens(tokens);});mode=0;
 check(cap.configure_sequence({},0,0,0,0)==0);check(!cap.trace_tokens(tokens).sequence_roots);
 for(int abi:{6,8}){api.abi=abi;detail::TraceCapture old(api,&mode,8192);reject([&]{old.configure_sequence(layout,1,1,2,32);});}
 api.abi=9;api.seq_replay=nullptr;detail::TraceCapture incomplete(api,&mode,8192);reject([&]{incomplete.configure_sequence(layout,1,1,2,32);});

 static int allocated=8192;
 api.seq_replay=seq_replay;
 api.context_acquire=[](void*,int requested){allocated=requested;return requested;};
 api.seq_configure=[](void*,const std::uint32_t*,std::uint32_t n,std::uint32_t,std::uint32_t,std::uint32_t,std::uint32_t){return n && allocated>2048 ? -3 : 0;};
 detail::TraceCapture pressure(api,&mode,8192);
 pressure.configure(manifest,8192,7);
 check(pressure.configure_sequence(layout,1,1,2,32)==10);
 check(pressure.allocated_context()==2048);
 pressure.use_task_context();
 reject([&]{pressure.configure_sequence(layout,1,1,2,32,3000);});
 check(pressure.allocated_context()>=3000);

 api.clear_allocation_error=[](){return 2;};
 detail::TraceCapture cleared(api,&mode,8192);
 cleared.configure(manifest,8192,7);
 check(cleared.configure_sequence(layout,1,1,2,32)==10);
 api.clear_allocation_error=[](){return 700;};
 detail::TraceCapture poisoned(api,&mode,8192);
 poisoned.configure(manifest,8192,7);
 allocated=8192;
 reject([&]{poisoned.configure_sequence(layout,1,1,2,32);});
 api.clear_allocation_error=nullptr;
 api.error=[](){return "prompt: 5000 prompt tokens do not fit the 4096-token context";};
 detail::TraceCapture overflow(api,&mode,8192);
 overflow.configure(manifest,8192,7);
 check(overflow.configure_sequence(layout,1,1,2,32)==10);
 mode=9;
 bool typed_overflow=false;
 try{overflow.generate("hello",nullptr,1,0,0);}
 catch(const TraceContextOverflow &){typed_overflow=true;}
 check(typed_overflow);
 mode=0;
 api.seq_configure=[](void*,const std::uint32_t*,std::uint32_t,std::uint32_t,std::uint32_t,std::uint32_t,std::uint32_t){return 0;};
 api.memory_info=[](std::size_t *free,std::size_t *total){
   *free=(allocated<=2048 ? 256U : 128U)<<20;*total=8ULL<<30;return 0;
 };
 allocated=32768;
 detail::TraceCapture fitted(api,&mode,32768);
 fitted.configure(manifest,8192,7);
 check(fitted.configure_sequence(layout,1,1,2,32)==10);
 check(fitted.allocated_context()==2048);
 api.memory_info=[](std::size_t *free,std::size_t *total){*free=128U<<20;*total=8ULL<<30;return 0;};
 detail::TraceCapture too_tight(api,&mode,8192);
 too_tight.configure(manifest,8192,7);
 reject([&]{too_tight.configure_sequence(layout,1,1,2,32);});
 check(too_tight.allocated_context()==1024);
 api.abi=16;
 api.memory_info=nullptr;
 api.tokenize=[](void*, const char *text, int len, int special, std::int32_t *out, int cap) {
   if (!special) return 0;
   check(cap>0);
   const std::string_view segment(text,len);
   *out=segment=="<|box_end|>" ? 248050 : segment=="<|fim_suffix|>" ? 248062 : 4;
   return 1;
 };

 api.decision_rows=[](void*, std::uint32_t *positions, int capacity, float *rows,
                      std::size_t row_capacity, int *count) {
   check(capacity==2 && row_capacity==1024);
   positions[0]=mode==11 ? 1 : 0;
   positions[1]=1;
   rows[0]=mode==12 ? std::numeric_limits<float>::quiet_NaN() : 1.5F;
   rows[256]=2.0F;
   rows[512]=12.0F;
   *count=mode==13 ? 1 : 2;
   return mode==14 ? 256 : 512;
 };
 const std::array<std::int32_t,2> kev_tokens{248050,248062};
 detail::TraceCapture kev(api,&mode,8192);
 kev.configure(manifest,128,7);
 reject([&]{kev.trace_kev(kev_tokens,1);});
 check(kev.configure_sequence(layout,1,1,2,32)==10);
 const auto decision=kev.trace_kev(kev_tokens,1);
 check(decision.prompt.sequence_roots && decision.positions==std::vector<std::uint32_t>({0,1}));
 check(decision.head_rows.size()==2 && decision.head_rows[0][0]==1.5F);
 check(decision.answer == std::vector<std::uint8_t>({'K','X','D','A',1,0,0,0,0,0,0,192,63}));
 reject([&]{kev.trace_kev(tokens,1);});
 reject([&]{kev.trace_kev(kev_tokens,2);});
 for(mode=11;mode<=14;++mode) reject([&]{kev.trace_kev(kev_tokens,1);});
 mode=0;
 api.read=[](void*,std::uint8_t *out,std::size_t cap,std::uint32_t *batch,
             std::size_t size,std::uint32_t *count) {
   std::memset(out,1,cap);
   std::fill_n(batch,size,1);
   *count=static_cast<std::uint32_t>(size);
   return 0;
 };
 api.decision_rows=[](void*,std::uint32_t *positions,int cap,float*,std::size_t,int *count) {
   check(cap==2);
   positions[0]=35;
   positions[1]=36;
   *count=2;
   return 512;
 };
 detail::TraceCapture plan_capture(api,&mode,8192);
 plan_capture.configure(manifest,128,7);
 plan_capture.configure_sequence(layout,1,1,2,32);
 std::vector<std::uint8_t> plan{'N','X','K','P',1};
 const auto emit=[&](std::uint8_t kind,std::string_view bytes) {
   plan.push_back(kind);
   for(unsigned i=0;i<4;++i)plan.push_back(static_cast<std::uint8_t>(bytes.size()>>(8*i)));
   plan.insert(plan.end(),bytes.begin(),bytes.end());
 };
 emit(1,"<|fim_prefix|>");
 emit(2,std::string(128,'\0'));
 emit(0,"\n");
 emit(0,"state");
 emit(1,"<|fim_middle|>");
 emit(0,"question");
 emit(1,"<|box_start|>");
 emit(0,"option");
 emit(1,"<|box_end|>");
 emit(1,"<|fim_suffix|>");
 const auto rendered=plan_capture.trace_kev_plan(plan);
 check(rendered.prompt.tokens.size()==37 && rendered.positions[0]==35);
 auto invalid=plan;
 invalid.pop_back();
 reject([&]{plan_capture.trace_kev_plan(invalid);});
 invalid=plan;
 invalid[4]=2;
 reject([&]{plan_capture.trace_kev_plan(invalid);});
 std::cout<<"ABI16_KEV_CAPTURE_CPU=PASS runtime=MOCK\n";
 std::cout<<"ABI9_SEQUENCE_CPU=PASS capture_replay=MOCK malformed=REJECTED gpu=NOT_USED\n";
}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
