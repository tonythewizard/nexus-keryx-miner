#include "keryx/nexus/developer_config.hpp"
#include "keryx/nexus/consensus/cuda_resident.hpp"
#include <cuda.h>
#include <chrono>
#include "keryx/nexus/consensus/resident_route.hpp"
#include "keryx/nexus/pom_vram_admission.hpp"
#include "keryx/nexus/gpu_device_policy.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <unordered_map>
namespace keryx::nexus::consensus {
namespace {

extern "C" const unsigned char _binary_nexus_resident_cubin_start[];
void check(CUresult r,const char *where) {
  if(r==CUDA_SUCCESS)return;
  const char *name=nullptr,*detail=nullptr;cuGetErrorName(r,&name);cuGetErrorString(r,&detail);
  throw std::runtime_error(std::string(where)+": "+(name?name:"UNKNOWN")+" "+(detail?detail:""));
}
std::string uuid_text(const CUuuid &u) {
  std::ostringstream s;s<<"GPU-"<<std::hex<<std::setfill('0');
  for(unsigned i=0;i<16;++i){if(i==4||i==6||i==8||i==10)s<<'-';s<<std::setw(2)<<unsigned(static_cast<unsigned char>(u.bytes[i]));}return s.str();
}
struct Context {CUdevice device{};CUcontext value{};bool retained{};
  ~Context(){if(retained)cuDevicePrimaryCtxRelease(device);}
};
struct Buffer {CUdeviceptr ptr{};CUcontext context{};
  Buffer()=default;Buffer(const Buffer&)=delete;Buffer&operator=(const Buffer&)=delete;
  Buffer(Buffer&&o)noexcept:ptr(o.ptr),context(o.context){o.ptr=0;}
  ~Buffer(){if(ptr){cuCtxSetCurrent(context);cuMemFree(ptr);}}
  void release_checked(){if(ptr){check(cuCtxSetCurrent(context),"PoM cleanup context");check(cuMemFree(ptr),"PoM cleanup allocation");ptr=0;}}
  void allocate(std::size_t n, std::uint64_t PomVramBudget::*resource = &PomVramBudget::other_bytes) {
    check(cuCtxGetCurrent(&context), "allocation context");
    const auto result = cuMemAlloc(&ptr, n);
    if (result == CUDA_ERROR_OUT_OF_MEMORY) {
      // Report the actual failed allocation and capacity observed at failure.
      PomVramBudget budget{.reserve_bytes = 0};
      budget.*resource = n;
      std::size_t free = 0, total = 0;
      if (cuMemGetInfo(&free, &total) == CUDA_SUCCESS) budget.free_bytes = free;
      throw PomVramAdmissionDenied(budget, PomAdmissionPhase::CudaOom);
    }
    check(result, "resident cuMemAlloc");
  }
};
struct V5Resources {
  V5PadSpec spec;
  Buffer pad,bases,prefix,lut;
  std::uint32_t tensor_count{},pad_steps{};
  std::uint64_t reciprocal{};
};
struct Resources {CUcontext context{};CUmodule module{};CUstream stream{};CUevent begin{},end{};
  void *pinned_host{};
  ~Resources(){if(context)cuCtxSetCurrent(context);if(stream)cuStreamSynchronize(stream);if(pinned_host)cuMemFreeHost(pinned_host);if(begin)cuEventDestroy(begin);if(end)cuEventDestroy(end);if(stream)cuStreamDestroy(stream);if(module)cuModuleUnload(module);}
};
struct V4Witness {
  Buffer offsets,pairs;
};
struct V4Paths {
  Buffer metadata,addresses;
};
struct LockstepKernel {
  const char *override_name;
  const char *route_name;
  const char *entry;
  unsigned nonces,threads,shared_bytes;
  CUfunction function{};
};
std::uint64_t le64(const std::uint8_t *p){std::uint64_t v=0;for(unsigned i=0;i<8;++i)v|=std::uint64_t(p[i])<<(8*i);return v;}
}

std::optional<CudaMemoryInfo> cuda_pom_memory_info(std::string_view uuid) {
  CUdevice device{};
  CUuuid id{};
  unsigned int flags = 0;
  int active = 0;
  if (cuInit(0) != CUDA_SUCCESS || cuDeviceGet(&device, 0) != CUDA_SUCCESS ||
      cuDeviceGetUuid(&id, device) != CUDA_SUCCESS ||
      uuid_text(id) != uuid || cuDevicePrimaryCtxGetState(device, &flags, &active) != CUDA_SUCCESS ||
      !active) return std::nullopt;
  Context context;
  context.device = device;
  if (cuDevicePrimaryCtxRetain(&context.value, device) != CUDA_SUCCESS) return std::nullopt;
  context.retained = true;
  if (cuCtxPushCurrent(context.value) != CUDA_SUCCESS) return std::nullopt;
  CudaMemoryInfo info;
  const auto result = cuMemGetInfo(&info.free_bytes, &info.total_bytes);
  CUcontext popped{};
  if (cuCtxPopCurrent(&popped) != CUDA_SUCCESS || result != CUDA_SUCCESS) return std::nullopt;
  return info;
}

struct CudaResidentSearch::Impl {
  Context ctx; // last released: model context is never reset
  std::vector<Buffer> uploads;
  Buffer bases,prefix,lut,winner,sponge,h10_seeds;
  std::unique_ptr<Buffer> tile_folds;
  std::vector<std::pair<std::uint64_t,std::uint64_t>> expected_folds;
  std::unique_ptr<V4Witness> v4_witness;
  std::unique_ptr<V4Paths> v4_paths;
  std::optional<std::size_t> previous_persist_limit;
  CUfunction path_kernel{},metadata_kernel{},prepare_paths_kernel{};
  ResidentWitnessTiles host_witness; // One bounded staging buffer; released with PoM on AI preemption.
  std::unique_ptr<V5Resources> v5;
  Resources resources;
  CUfunction v5_kernel{},v5_2x_kernel{},pad_fill_kernel{};
  std::array<LockstepKernel,6> lockstep_kernels{{
    {"w2_inplace","v5_lockstep_w2_inplace","pom_walk_v5_lockstep_w2_inplace",8,64,16*1024},
    {"ls4_inplace","v5_lockstep4_inplace","pom_walk_v5_lockstep4_inplace",4,32,8*1024},
    {"ls2_inplace","v5_lockstep2_inplace","pom_walk_v5_lockstep2_inplace",2,32,4*1024},
    {"w2","v5_lockstep_w2","pom_mine_v5_lockstep_w2_seeded",8,64,24*1024},
    {"ls4","v5_lockstep4","pom_mine_v5_lockstep_seeded",4,32,12*1024},
    {"ls2","v5_lockstep2","pom_mine_v5_lockstep2_seeded",2,32,6*1024},
  }};
  const LockstepKernel *lockstep{};
  CUfunction seed_kernel{},fold_kernel{},witness_offsets_kernel{},witness_pairs_kernel{};
  bool contiguous_weights{false};
  bool winner_dirty{true};
  std::string_view last_kernel,last_reason;
  std::uint64_t x2_batches{}, fallback_batches{}, trace_batches{}, completed_nonces{};
  std::chrono::steady_clock::time_point route_report{};
  std::uint64_t contiguous_wbase{0};
  std::uint32_t tensor_count{},shift{12};
  std::uint64_t tiles{},reciprocal{};
  std::vector<std::uint64_t> canonical_bases,canonical_prefix;
  std::vector<std::uint16_t> host_lut;
  Hash cached_sponge_pph{};
  std::uint64_t cached_sponge_timestamp{};
  std::uint64_t cached_sponge_daa{};
  bool sponge_valid{false};
#ifdef NEXUS_TEST_POM_ALLOCATOR
  Impl(){tiles=1048576;canonical_bases={4096};canonical_prefix={0,tiles*32};}
#endif
  ~Impl() {
    if (previous_persist_limit && cuCtxSetCurrent(ctx.value)==CUDA_SUCCESS &&
        cuStreamSynchronize(resources.stream)==CUDA_SUCCESS) {
      (void)cuCtxResetPersistingL2Cache();
      (void)cuCtxSetLimit(CU_LIMIT_PERSISTING_L2_CACHE_SIZE,*previous_persist_limit);
    }
  }

  std::uint64_t fold_bytes() const { return ((tiles+1)&~std::uint64_t(1))*8; }

  void set_fold_window(bool use_folds) {
    if (use_folds==previous_persist_limit.has_value()) return;
    CUstreamAttrValue win{};
    if (!use_folds) {
      check(cuStreamSetAttribute(resources.stream,CU_STREAM_ATTRIBUTE_ACCESS_POLICY_WINDOW,&win),"disable resident fold window");
      check(cuCtxResetPersistingL2Cache(),"reset resident persisting L2 lines");
      check(cuCtxSetLimit(CU_LIMIT_PERSISTING_L2_CACHE_SIZE,*previous_persist_limit),"restore resident L2 limit");
      previous_persist_limit.reset();
      return;
    }
    int max_persist=0,max_window=0;
    std::size_t previous=0;
    if (cuDeviceGetAttribute(&max_persist,CU_DEVICE_ATTRIBUTE_MAX_PERSISTING_L2_CACHE_SIZE,ctx.device)!=CUDA_SUCCESS ||
        cuDeviceGetAttribute(&max_window,CU_DEVICE_ATTRIBUTE_MAX_ACCESS_POLICY_WINDOW_SIZE,ctx.device)!=CUDA_SUCCESS ||
        max_persist<=0 || max_window<=0 ||
        cuCtxGetLimit(&previous,CU_LIMIT_PERSISTING_L2_CACHE_SIZE)!=CUDA_SUCCESS) return;
    const auto limit=static_cast<std::size_t>(std::min(max_persist,3*1024*1024));
    if (cuCtxSetLimit(CU_LIMIT_PERSISTING_L2_CACHE_SIZE,limit)!=CUDA_SUCCESS) return;
    win.accessPolicyWindow.base_ptr=reinterpret_cast<void*>(tile_folds->ptr);
    win.accessPolicyWindow.num_bytes=std::min<std::size_t>({fold_bytes(),limit,static_cast<std::size_t>(max_window)});
    win.accessPolicyWindow.hitRatio=1.0f;
    win.accessPolicyWindow.hitProp=CU_ACCESS_PROPERTY_PERSISTING;
    win.accessPolicyWindow.missProp=CU_ACCESS_PROPERTY_NORMAL;
    if (cuStreamSetAttribute(resources.stream,CU_STREAM_ATTRIBUTE_ACCESS_POLICY_WINDOW,&win)==CUDA_SUCCESS)
      previous_persist_limit=previous;
    else
      check(cuCtxSetLimit(CU_LIMIT_PERSISTING_L2_CACHE_SIZE,previous),"restore resident L2 limit");
  }

  void ensure_folds(bool trace = false) {
    if (tile_folds && !trace) return;
    const auto bytes=fold_bytes();
    std::size_t free=0,total=0;
    check(cuMemGetInfo(&free,&total),"tile fold and trace VRAM budget");
    require_pom_vram(pom_fold_trace_budget(tile_folds ? 0 : bytes, trace, free),
                     PomAdmissionPhase::FoldAdmission);
    if (tile_folds) return;
    auto next=std::make_unique<Buffer>();
    next->allocate(bytes, &PomVramBudget::fold_bytes);
    if(bytes>tiles*8)check(cuMemsetD8(next->ptr+tiles*8,0,bytes-tiles*8),"initialize tile fold padding");
    void *args[]={&bases.ptr,&prefix.ptr,&tensor_count,&tiles,&lut.ptr,&shift,&next->ptr};
    check(cuLaunchKernel(fold_kernel,static_cast<unsigned>((tiles+127)/128),1,1,128,1,1,0,resources.stream,args,nullptr),"prepare immutable tile folds");
    check(cuStreamSynchronize(resources.stream),"complete immutable tile folds");
    for (const auto &[tile,expected]:expected_folds) {
      std::uint64_t actual=0;
      check(cuMemcpyDtoH(&actual,next->ptr+tile*8,8),"immutable tile fold byte gate");
      if(actual!=expected)throw std::runtime_error("immutable tile fold disagrees with canonical GGUF bytes");
    }
    tile_folds=std::move(next);
    std::cout<<"RESIDENT_FOLDS=PASS tile_fold_bytes="<<bytes<<" fold_gate=all_tensor_boundaries_plus_129\n"<<std::flush;
  }

  void ensure_v4_witness() {
    if (v4_witness) return;
    constexpr std::size_t offset_bytes=walk_steps*sizeof(std::uint64_t);
    constexpr std::size_t pair_bytes=walk_steps*2*tile_bytes;
    std::size_t free=0,total=0;
    check(cuMemGetInfo(&free,&total),"v4 witness VRAM budget");
    auto budget = pom_fold_trace_budget(tile_folds ? 0 : fold_bytes(), false, free);
    budget.trace_bytes = offset_bytes + pair_bytes;
    budget.alignment_bytes += 2 * PomVramBudget::alignment_per_allocation;
    require_pom_vram(budget, PomAdmissionPhase::FoldAdmission);
    ensure_folds();
    auto next=std::make_unique<V4Witness>();
    next->offsets.allocate(offset_bytes, &PomVramBudget::trace_bytes);
    next->pairs.allocate(pair_bytes, &PomVramBudget::trace_bytes);
    v4_witness=std::move(next);
  }

  void ensure_v4_paths() {
    if (v4_paths) return;
    ensure_v4_witness();
    const auto metadata_bytes=tiles*16;
    constexpr std::size_t path_bytes=18432ULL*256*8;
    std::size_t free=0,total=0;
    check(cuMemGetInfo(&free,&total),"v4 path VRAM budget");
    if (free<metadata_bytes+path_bytes+64ULL*1024*1024)
      throw std::runtime_error("insufficient VRAM for bounded v4 address pipeline");
    auto next=std::make_unique<V4Paths>();
    next->addresses.allocate(path_bytes, &PomVramBudget::metadata_bytes);
    next->metadata.allocate(metadata_bytes, &PomVramBudget::metadata_bytes);
    void *args[]={&bases.ptr,&prefix.ptr,&tensor_count,&tiles,&lut.ptr,&shift,&tile_folds->ptr,&next->metadata.ptr};
    check(cuLaunchKernel(metadata_kernel,static_cast<unsigned>((tiles+127)/128),1,1,128,1,1,0,resources.stream,args,nullptr),"build immutable v4 address metadata");
    check(cuStreamSynchronize(resources.stream),"complete immutable v4 address metadata");
    v4_paths=std::move(next);
    std::cout<<"V4_PATH_PIPELINE=READY metadata_bytes="<<metadata_bytes<<" path_bytes="<<path_bytes<<" kernel=register_double_buffer"<<std::endl;
  }

  Impl(const std::string &uuid,const model::ReadOnlyGguf &gguf,const std::vector<opoi::ResidentTensor>&tensors,std::optional<opoi::CanonicalWeightBlob> canonical_blob){
    const char *visible=std::getenv("CUDA_VISIBLE_DEVICES");
    if(uuid!=primary_gpu_uuid()||!visible||uuid!=visible)throw std::runtime_error("resident solver requires exclusive authorized GPU UUID");
    check(cuInit(0),"cuInit");int count=0;check(cuDeviceGetCount(&count),"visible device count");
    if(count!=1)throw std::runtime_error("resident solver sees more than one device");
    check(cuDeviceGet(&ctx.device,0),"select visible device");CUuuid id{};check(cuDeviceGetUuid(&id,ctx.device),"verify UUID");
    if(uuid_text(id)!=uuid)throw std::runtime_error("resident solver UUID mismatch");
    int major=0,minor=0;check(cuDeviceGetAttribute(&major,CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR,ctx.device),"SM major");check(cuDeviceGetAttribute(&minor,CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR,ctx.device),"SM minor");
    char device_name[256]{};check(cuDeviceGetName(device_name,sizeof(device_name),ctx.device),"GPU model");
    require_cuda_model(device_name,major,minor,std::getenv("NEXUS_PRIMARY_GPU_NAME"));
    (void)cuDevicePrimaryCtxSetFlags(ctx.device, CU_CTX_SCHED_SPIN);
    check(cuDevicePrimaryCtxRetain(&ctx.value,ctx.device),"retain shared primary context");ctx.retained=true;
    check(cuCtxSetCurrent(ctx.value),"bind shared primary context");resources.context=ctx.value;
    check(cuCtxSynchronize(),"synchronize shared primary context");
    const auto &canonical=gguf.canonical_tensors();
    if(canonical.empty()||canonical.size()>65535||tensors.empty())throw std::runtime_error("canonical resident tensor count mismatch");
    std::unordered_map<std::string_view, std::pair<const opoi::ResidentTensor*, std::size_t>> by_name;
    by_name.reserve(tensors.size());
    for(const auto &t:tensors){
      auto &slot=by_name[t.name];
      slot.first=&t;
      ++slot.second;
    }
    struct PlannedTensor {
      const model::Tensor *gguf_tensor{};
      const opoi::ResidentTensor *resident{};
    };
    std::vector<PlannedTensor> plan;
    plan.reserve(canonical.size());
    std::vector<CanonicalTensorSlot> planned_slots;
    planned_slots.reserve(canonical.size());
    for(const auto &g:canonical){
      const opoi::ResidentTensor *matched=nullptr;
      if(auto it=by_name.find(g.name); it!=by_name.end() && it->second.second==1 &&
          it->second.first->bytes==g.bytes && it->second.first->address!=0){
        matched=it->second.first;
      }
      plan.push_back({&g, matched});
      planned_slots.push_back(matched ? CanonicalTensorSlot{matched->address, matched->bytes, matched->device}
                                      : CanonicalTensorSlot{0, g.bytes, false});
    }
    std::vector<std::uint64_t> host_bases,host_offsets,host_prefix{0};
    std::size_t host_uploaded=0,borrowed=0,gguf_uploaded=0;
    const std::uint64_t max_upload_bytes = (gguf.chunk_count() * 32ULL) / 4ULL;
    if(canonical_blob) {
      if(!canonical_blob_matches(planned_slots,canonical_blob->address,canonical_blob->bytes) ||
          canonical_blob->bytes!=gguf.chunk_count()*32) {
        canonical_blob.reset();
      } else {
        CUcontext owner{};int ordinal=-1;
        check(cuPointerGetAttribute(&owner,CU_POINTER_ATTRIBUTE_CONTEXT,canonical_blob->address),"canonical blob context");
        check(cuPointerGetAttribute(&ordinal,CU_POINTER_ATTRIBUTE_DEVICE_ORDINAL,canonical_blob->address),"canonical blob device");
        if(owner!=ctx.value || ordinal!=0)throw std::runtime_error("canonical blob belongs to another device/context");
      }
    }
    platform::ReadOnlyFile canonical_file(gguf.path());
    for(const auto &entry:plan){
      const auto &g=*entry.gguf_tensor;
      const auto chunks=g.bytes/32;if(!chunks)continue;
      const std::uint64_t upload_bytes=chunks*32;
      CUdeviceptr ptr=0;
      if(entry.resident && entry.resident->device){
        ptr=entry.resident->address;
        CUcontext owner{};int ordinal=-1;
        check(cuPointerGetAttribute(&owner,CU_POINTER_ATTRIBUTE_CONTEXT,ptr),"tensor context");
        check(cuPointerGetAttribute(&ordinal,CU_POINTER_ATTRIBUTE_DEVICE_ORDINAL,ptr),"tensor device");
        if(owner!=ctx.value||ordinal!=0)throw std::runtime_error("resident tensor belongs to an unauthorized context/device");
        ++borrowed;
        if(canonical_blob) {
          const auto at=canonical_blob->address+host_prefix.back()*32;
          if(at!=ptr)check(cuMemcpyDtoD(at,ptr,upload_bytes),"fill engine canonical device slot");
          ptr=at;
        }
      }else if(entry.resident){
        if(!canonical_blob && host_uploaded + upload_bytes > max_upload_bytes)
          throw std::runtime_error("host resident tensor upload exceeds 25% budget: "+g.name+" bytes="+std::to_string(upload_bytes));
        if(canonical_blob) {
          ptr=canonical_blob->address+host_prefix.back()*32;
        } else {
          std::size_t free=0,total=0;check(cuMemGetInfo(&free,&total),"resident upload VRAM budget");
          require_pom_vram({.other_bytes = upload_bytes, .free_bytes = free}, PomAdmissionPhase::PadAdmission);
          uploads.emplace_back();uploads.back().allocate(upload_bytes);ptr=uploads.back().ptr;
        }
        check(cuMemcpyHtoD(ptr,reinterpret_cast<const void*>(entry.resident->address),upload_bytes),"upload CPU resident tensor");
        host_uploaded+=upload_bytes;
      }else{
        if(!canonical_blob && host_uploaded + upload_bytes > max_upload_bytes)
          throw std::runtime_error("canonical GGUF fallback upload exceeds 25% budget: "+g.name+" bytes="+std::to_string(upload_bytes));
        if(canonical_blob) {
          ptr=canonical_blob->address+host_prefix.back()*32;
        } else {
          std::size_t free=0,total=0;check(cuMemGetInfo(&free,&total),"resident fallback upload VRAM budget");
          require_pom_vram({.other_bytes = upload_bytes, .free_bytes = free}, PomAdmissionPhase::PadAdmission);
          uploads.emplace_back();uploads.back().allocate(upload_bytes);ptr=uploads.back().ptr;
        }
        std::vector<std::uint8_t> buf(upload_bytes);
        canonical_file.read_at(buf.data(), buf.size(), gguf.tensor_data_offset()+g.data_offset);
        check(cuMemcpyHtoD(ptr,buf.data(),buf.size()),"upload canonical GGUF fallback tensor");
        host_uploaded+=upload_bytes;
        gguf_uploaded+=upload_bytes;
      }
      host_bases.push_back(ptr);host_offsets.push_back(gguf.tensor_data_offset()+g.data_offset);host_prefix.push_back(host_prefix.back()+chunks);
    }
    if(host_prefix.back()!=gguf.chunk_count()||host_prefix.back()<32)throw std::runtime_error("canonical resident chunk count mismatch");
    canonical_bases=host_bases;canonical_prefix=host_prefix;
    tensor_count=static_cast<std::uint32_t>(host_bases.size());tiles=host_prefix.back()/32;
    reciprocal=std::numeric_limits<std::uint64_t>::max()/tiles;
    // Verify canonical bytes at EVERY tensor boundary and 129 deterministic samples.
    (void)gguf_uploaded;
    auto compare_chunk=[&](std::uint64_t chunk){
      const auto j=static_cast<std::size_t>(std::upper_bound(host_prefix.begin(),host_prefix.end(),chunk)-host_prefix.begin()-1);
      std::array<std::uint8_t,32> gpu{},expected{};
      check(cuMemcpyDtoH(gpu.data(),host_bases[j]+(chunk-host_prefix[j])*32,32),"resident byte gate");
      canonical_file.read_at(expected.data(),expected.size(),host_offsets[j]+(chunk-host_prefix[j])*32);
      if(gpu!=expected)throw std::runtime_error("resident canonical bytes do not match official GGUF");
    };
    for(std::size_t j=0;j<host_bases.size();++j){compare_chunk(host_prefix[j]);compare_chunk(host_prefix[j+1]-1);}
    for(std::uint64_t i=0;i<129;++i)compare_chunk((i*(host_prefix.back()-1))/128);
    const auto entries=static_cast<std::size_t>(((host_prefix.back()-1)>>shift)+1);
    std::vector<std::uint16_t> host_lut(entries);
    for(std::size_t i=0;i<entries;++i){const auto chunk=std::uint64_t(i)<<shift;const auto j=std::upper_bound(host_prefix.begin(),host_prefix.end(),chunk)-host_prefix.begin()-1;host_lut[i]=static_cast<std::uint16_t>(j);}
    this->host_lut=host_lut;
    bases.allocate(host_bases.size()*8, &PomVramBudget::metadata_bytes);
    prefix.allocate(host_prefix.size()*8, &PomVramBudget::metadata_bytes);
    lut.allocate(host_lut.size()*2, &PomVramBudget::metadata_bytes);
    winner.allocate(8);sponge.allocate(25*8);h10_seeds.allocate(18432*8);
    check(cuMemcpyHtoD(bases.ptr,host_bases.data(),host_bases.size()*8),"copy tensor descriptors");check(cuMemcpyHtoD(prefix.ptr,host_prefix.data(),host_prefix.size()*8),"copy canonical prefix");check(cuMemcpyHtoD(lut.ptr,host_lut.data(),host_lut.size()*2),"copy chunk LUT");
    {
      const auto layout=inspect_canonical_layout(host_bases,host_prefix);
      contiguous_weights=layout.contiguous;
      contiguous_wbase=host_bases.empty()?0:host_bases.front();
      std::size_t free=0,total=0;check(cuMemGetInfo(&free,&total),"layout VRAM inspection");
      std::cout<<"POM_WEIGHT_LAYOUT contiguous="<<(layout.contiguous?"true":"false")
               <<" tensors="<<host_bases.size()<<" first_mismatch="<<layout.first_mismatch
               <<" model_bytes="<<host_prefix.back()*32<<" host_uploaded_bytes="<<host_uploaded
               <<" free_vram_bytes="<<free<<" borrowed_canonical="<<(canonical_blob?"true":"false")
               <<" extra_weight_allocations="<<uploads.size()<<"\n"<<std::flush;
    }
    check(cuModuleLoadData(&resources.module,_binary_nexus_resident_cubin_start),"load resident multi-architecture image");
    check(cuModuleGetFunction(&v5_kernel,resources.module,"nexus_resident_search_v5"),"v5 resident kernel entry point");
    (void)cuModuleGetFunction(&v5_2x_kernel,resources.module,"nexus_resident_search_v5_2x");
    const char *override_name=std::getenv("NEXUS_CUDA_KERNEL");
    const char *wanted=override_name;
    if (!wanted) {
      const bool legacy_w1=std::getenv("NEXUS_CUDA_LOCKSTEP_W1")!=nullptr;
      const bool legacy_ls4=std::getenv("NEXUS_CUDA_LOCKSTEP4")!=nullptr;
      wanted=legacy_ls4?"ls4":legacy_w1?"ls2":"ls4_inplace";
    }
    const auto selected=std::find_if(lockstep_kernels.begin(),lockstep_kernels.end(),
      [wanted](const auto &candidate){return std::string_view(candidate.override_name)==wanted;});
    if (selected==lockstep_kernels.end()) throw std::invalid_argument("invalid NEXUS_CUDA_KERNEL");
    const auto status=cuModuleGetFunction(&selected->function,resources.module,selected->entry);
    if (status==CUDA_SUCCESS) lockstep=&*selected;
    else if (override_name || status!=CUDA_ERROR_NOT_FOUND) check(status,selected->entry);
    check(cuModuleGetFunction(&pad_fill_kernel,resources.module,"nexus_v5_pad_fill"),"v5 pad fill entry point");
    check(cuModuleGetFunction(&seed_kernel,resources.module,"nexus_h10_seeds"),"H10 seed entry point");
    check(cuModuleGetFunction(&fold_kernel,resources.module,"nexus_tile_folds"),"immutable tile fold entry point");
    check(cuModuleGetFunction(&witness_offsets_kernel,resources.module,"nexus_witness_offsets"),"witness offsets entry point");
    check(cuModuleGetFunction(&witness_pairs_kernel,resources.module,"nexus_witness_pairs"),"witness pairs entry point");
    check(cuStreamCreate(&resources.stream,CU_STREAM_NON_BLOCKING),"resident stream");
    check(cuEventCreate(&resources.begin,0),"resident begin event");
    check(cuEventCreate(&resources.end,CU_EVENT_BLOCKING_SYNC),"resident end event");
    check(cuMemHostAlloc(&resources.pinned_host,256,0),"allocate pinned host staging");
    check(cuModuleGetFunction(&path_kernel,resources.module,"path_register_search"),"v4 path search entry point");
    check(cuModuleGetFunction(&metadata_kernel,resources.module,"build_metadata"),"v4 metadata entry point");
    check(cuModuleGetFunction(&prepare_paths_kernel,resources.module,"prepare_paths"),"v4 paths entry point");
    // Check folds at every tensor boundary plus dispersed deterministic samples.
    auto sample_fold=[&](std::uint64_t tile){
      if(tile>=tiles)return; // incomplete canonical tail is committed but never walked
      std::array<std::uint8_t,tile_bytes> bytes{};gguf.read_tile_into(tile,bytes);
      std::uint64_t expected=0;
      for(unsigned wd=0;wd<8;++wd){std::uint64_t word=0;for(unsigned j=0;j<4;++j)word|=std::uint64_t(bytes[wd*4+j])<<(8*j);expected=mix64(expected^word);}
      expected_folds.emplace_back(tile,expected);
    };
    for(std::size_t j=0;j<canonical_bases.size();++j){sample_fold(canonical_prefix[j]/32);sample_fold((canonical_prefix[j+1]-1)/32);}
    for(std::uint64_t i=0;i<129;++i)sample_fold(i*(tiles-1)/128);
    std::cout<<"RESIDENT_MODEL=PASS tensors="<<tensor_count<<" borrowed_device_tensors="<<borrowed<<" host_uploaded_bytes="<<host_uploaded<<" byte_gate=all_tensor_boundaries_plus_129 primary_context=shared kernel=CUDA_INT8_NCF seed=H10_PRECOMPUTED scratch_bytes=147456\n"<<std::flush;
  }
};
CudaResidentSearch::CudaResidentSearch(const std::string &u,const model::ReadOnlyGguf &g,const std::vector<opoi::ResidentTensor>&t,std::optional<opoi::CanonicalWeightBlob> b):impl_(std::make_unique<Impl>(u,g,t,b)){}
CudaResidentSearch::~CudaResidentSearch()=default;
std::array<std::uint8_t,tile_bytes> CudaResidentSearch::read_tile(std::uint64_t tile) {
  auto &p=*impl_;
  if(tile>=p.tiles)throw std::out_of_range("resident tile outside canonical model");
  CUcontext cur=nullptr;
  if(cuCtxGetCurrent(&cur)!=CUDA_SUCCESS||cur!=p.ctx.value)
    check(cuCtxSetCurrent(p.ctx.value),"bind resident tile read context");
  std::array<std::uint8_t,tile_bytes> bytes{};
  std::uint64_t chunk=tile*32;std::size_t copied=0;
  while(copied<32) {
    const auto hint=(!p.host_lut.empty()&&(chunk>>p.shift)<p.host_lut.size())?p.host_lut[chunk>>p.shift]:0;
    const auto tensor=static_cast<std::size_t>(std::upper_bound(p.canonical_prefix.begin()+hint,p.canonical_prefix.end(),chunk)-p.canonical_prefix.begin()-1);
    if(tensor>=p.canonical_bases.size())throw std::runtime_error("resident canonical tile descriptor mismatch");
    const auto chunks=std::min<std::uint64_t>(32-copied,p.canonical_prefix[tensor+1]-chunk);
    if(!chunks)throw std::runtime_error("resident canonical tile segment is empty");
    check(cuMemcpyDtoH(bytes.data()+copied*32,p.canonical_bases[tensor]+(chunk-p.canonical_prefix[tensor])*32,chunks*32),"read canonical resident tile");
    copied+=chunks;chunk+=chunks;
  }
  return bytes;
}
std::array<std::array<std::uint8_t,tile_bytes>,2> CudaResidentSearch::read_tile_pair(std::uint64_t tile) {
  auto &p=*impl_;
  if(tile>=p.tiles)throw std::out_of_range("resident tile pair outside canonical model");
  const auto first=tile&~std::uint64_t(1);
  if(first+1>=p.tiles)throw std::out_of_range("resident tile pair lacks canonical sibling");
  CUcontext cur=nullptr;
  if(cuCtxGetCurrent(&cur)!=CUDA_SUCCESS||cur!=p.ctx.value)
    check(cuCtxSetCurrent(p.ctx.value),"bind resident tile pair context");
  std::array<std::uint8_t,2*tile_bytes> bytes{};
  std::uint64_t chunk=first*32;std::size_t copied=0;
  while(copied<64) {
    const auto hint=(!p.host_lut.empty()&&(chunk>>p.shift)<p.host_lut.size())?p.host_lut[chunk>>p.shift]:0;
    const auto tensor=static_cast<std::size_t>(std::upper_bound(p.canonical_prefix.begin()+hint,p.canonical_prefix.end(),chunk)-p.canonical_prefix.begin()-1);
    if(tensor>=p.canonical_bases.size())throw std::runtime_error("resident tile pair descriptor mismatch");
    const auto chunks=std::min<std::uint64_t>(64-copied,p.canonical_prefix[tensor+1]-chunk);
    if(!chunks)throw std::runtime_error("resident tile pair segment is empty");
    check(cuMemcpyDtoH(bytes.data()+copied*32,p.canonical_bases[tensor]+(chunk-p.canonical_prefix[tensor])*32,chunks*32),"read canonical resident siblings");
    copied+=chunks;chunk+=chunks;
  }
  std::array<std::array<std::uint8_t,tile_bytes>,2> result{};
  const auto position=static_cast<std::size_t>(tile&1);
  std::copy_n(bytes.data()+position*tile_bytes,tile_bytes,result[0].data());
  std::copy_n(bytes.data()+(position^1)*tile_bytes,tile_bytes,result[1].data());
  return result;
}
ResidentWitnessTiles CudaResidentSearch::read_witness_tiles(std::uint64_t seed) {
  ResidentWitnessTiles result;
  read_witness_tiles_into(seed,result);
  return result;
}
void CudaResidentSearch::read_witness_tiles_into(std::uint64_t seed, ResidentWitnessTiles &result) {
  auto &p=*impl_;
  if(p.v5)throw std::logic_error("v4 fold-only witness reconstruction is invalid for v5; use the full state walk");
  check(cuCtxSetCurrent(p.ctx.value),"bind witness gather context");
  p.ensure_v4_witness();
  result.pairs.resize(walk_steps);
  void *offset_params[]={&seed,&p.tiles,&p.reciprocal,&p.tile_folds->ptr,&p.v4_witness->offsets.ptr};
  check(cuLaunchKernel(p.witness_offsets_kernel,1,1,1,1,1,1,0,p.resources.stream,offset_params,nullptr),"reconstruct witness offsets");
  void *pair_params[]={&p.bases.ptr,&p.prefix.ptr,&p.tensor_count,&p.tiles,&p.lut.ptr,&p.shift,&p.v4_witness->offsets.ptr,&p.v4_witness->pairs.ptr};
  check(cuLaunchKernel(p.witness_pairs_kernel,walk_steps,1,1,64,1,1,0,p.resources.stream,pair_params,nullptr),"gather witness tile siblings");
  check(cuStreamSynchronize(p.resources.stream),"complete bounded witness gather");
  check(cuMemcpyDtoH(result.offsets.data(),p.v4_witness->offsets.ptr,sizeof(result.offsets)),"read witness offsets");
  check(cuMemcpyDtoH(result.pairs.data(),p.v4_witness->pairs.ptr,walk_steps*2*tile_bytes),"read witness tile siblings");
  for(auto off:result.offsets)if(off>=p.tiles)throw std::runtime_error("witness offset outside canonical model");
}
const ResidentWitnessTiles &CudaResidentSearch::read_witness_tiles_cached(std::uint64_t seed) {
  read_witness_tiles_into(seed,impl_->host_witness);
  return impl_->host_witness;
}
bool CudaResidentSearch::diagnostic_headroom_available() const {
  check(cuCtxSetCurrent(impl_->ctx.value),"bind diagnostic budget context");
  std::size_t free=0,total=0;check(cuMemGetInfo(&free,&total),"query diagnostic coexistence budget");
  // Preserve the verifier's 256 MiB reserve plus 8 MiB for its one-proof
  // cache (256 KiB), bounded staging/trace and module overhead.
  return free>=264ULL*1024*1024+(impl_->tile_folds?0:impl_->fold_bytes());
}
#ifdef NEXUS_TEST_POM_ALLOCATOR
CudaResidentSearch::CudaResidentSearch():impl_(std::make_unique<Impl>()){}
#endif
bool CudaResidentSearch::v5_ready_for(const V5PadSpec&spec) const noexcept {
  return impl_->v5 && impl_->v5->spec==spec;
}
std::uint64_t CudaResidentSearch::v5_pad_bytes() const noexcept {
  return impl_->v5?impl_->v5->spec.tiles*tile_bytes:0;
}
void CudaResidentSearch::release_v5() {
  auto&p=*impl_;check(cuCtxSetCurrent(p.ctx.value),"bind v5 release context");
  check(cuStreamSynchronize(p.resources.stream),"drain v5 before AI release");
  p.set_fold_window(false);
  p.v5.reset();
}
bool CudaResidentSearch::prepare_v5(const V5PadSpec&spec,const std::function<bool()>&cancelled) {
  auto&p=*impl_;
  release_v5(); // a cancelled rebuild must never leave a previous seed's pad usable
  const auto steps=v5_pad_steps(p.tiles,spec.tiles);
  if(spec.tiles>std::numeric_limits<std::size_t>::max()/tile_bytes)throw std::length_error("v5 pad allocation size overflow");
  if(cancelled&&cancelled())return false;
  const auto bytes=static_cast<std::size_t>(spec.tiles)*tile_bytes;
  const auto chunks=(p.tiles+spec.tiles)*32;
  const auto lut_entries=static_cast<std::size_t>(((chunks-1)>>p.shift)+1);
  std::vector<std::uint64_t>bases,prefix{0};const auto cap=p.tiles*32;
  for(std::size_t j=0;j<p.canonical_bases.size()&&p.canonical_prefix[j]<cap;++j){bases.push_back(p.canonical_bases[j]);prefix.push_back(std::min(cap,p.canonical_prefix[j+1]));}
  if(prefix.back()!=cap||bases.size()>=65535)throw std::runtime_error("invalid v5 canonical weight prefix");
  const auto metadata_bytes=(bases.size()+1+prefix.size()+1)*sizeof(std::uint64_t)+lut_entries*sizeof(std::uint16_t);
  std::size_t free=0,total=0;check(cuMemGetInfo(&free,&total),"v5 VRAM admission");
  // Traced verification uses the fallback route even with contiguous weights.
  require_pom_vram(pom_v5_budget(bytes, metadata_bytes, p.tile_folds ? 0 : p.fold_bytes(), free),
                   PomAdmissionPhase::PadAdmission);
  auto next=std::make_unique<V5Resources>();next->spec=spec;next->pad_steps=steps;
  next->reciprocal=UINT64_MAX/spec.tiles;
  try {
  next->pad.allocate(bytes, &PomVramBudget::pad_bytes);
  const auto words=v5_pad_seed_words(spec.seed);
  const auto entries=spec.tiles*32;
  // Each slice fills at most 32 MiB. Synchronize only this stream before checking
  // cancellation; partial contents are never published as a ready context pad.
  constexpr std::uint64_t slice_entries=32ULL*1024*1024/32;
  for(std::uint64_t first=0;first<entries;first+=slice_entries){
    if(cancelled&&cancelled())return false;
    auto count=std::min(slice_entries,entries-first);
    void*args[]={&next->pad.ptr,&first,&count,const_cast<std::uint64_t*>(&words[0]),const_cast<std::uint64_t*>(&words[1]),const_cast<std::uint64_t*>(&words[2]),const_cast<std::uint64_t*>(&words[3])};
    check(cuLaunchKernel(p.pad_fill_kernel,static_cast<unsigned>((count+127)/128),1,1,128,1,1,0,p.resources.stream,args,nullptr),"fill v5 pad slice");
    check(cuStreamSynchronize(p.resources.stream),"complete v5 pad slice");
  }
  if(cancelled&&cancelled())return false;
  bases.push_back(next->pad.ptr);prefix.push_back(chunks);
  next->tensor_count=static_cast<std::uint32_t>(bases.size());
  std::vector<std::uint16_t>lut(lut_entries);
  for(std::size_t j=0;j<lut_entries;++j)lut[j]=static_cast<std::uint16_t>(std::upper_bound(prefix.begin(),prefix.end(),std::uint64_t(j)<<p.shift)-prefix.begin()-1);
  next->bases.allocate(bases.size()*8, &PomVramBudget::metadata_bytes);
  next->prefix.allocate(prefix.size()*8, &PomVramBudget::metadata_bytes);
  next->lut.allocate(lut.size()*2, &PomVramBudget::metadata_bytes);
  check(cuMemcpyHtoD(next->bases.ptr,bases.data(),bases.size()*8),"v5 weight/pad descriptors");
  check(cuMemcpyHtoD(next->prefix.ptr,prefix.data(),prefix.size()*8),"v5 weight/pad prefix");
  check(cuMemcpyHtoD(next->lut.ptr,lut.data(),lut.size()*2),"v5 weight/pad LUT");
  if(cancelled&&cancelled())return false;
  p.v5=std::move(next);
  return true;
  } catch(const PomVramAdmissionDenied &) {
    check(cuStreamSynchronize(p.resources.stream),"drain partial v5 allocation");
    next->lut.release_checked();next->prefix.release_checked();next->bases.release_checked();next->pad.release_checked();
    throw;
  }
}
std::array<std::uint8_t,tile_bytes> CudaResidentSearch::read_v5_pad_tile(std::uint64_t tile) {
  auto&p=*impl_;if(!p.v5||tile>=p.v5->spec.tiles)throw std::out_of_range("v5 pad is not ready or tile outside pad");
  check(cuCtxSetCurrent(p.ctx.value),"bind v5 pad read context");
  std::array<std::uint8_t,tile_bytes>out{};check(cuMemcpyDtoH(out.data(),p.v5->pad.ptr+tile*tile_bytes,tile_bytes),"read bounded v5 pad sample");return out;
}
Walk CudaResidentSearch::diagnose_v5(const Hash&pph,std::uint64_t timestamp,std::uint64_t daa,std::uint64_t nonce) {
  if(!impl_->v5)throw std::logic_error("v5 pad is not ready");
  Walk trace;Hash target{};target.fill(255);(void)run_impl(pph,timestamp,daa,target,nonce,1,{},&trace);return trace;
}
ResidentSearchResult CudaResidentSearch::run(const Hash&pph,std::uint64_t timestamp,std::uint64_t daa,const Hash&target,
    std::uint64_t start,std::uint64_t count,const std::function<void(bool)>&after_enqueue) {
  return run_impl(pph,timestamp,daa,target,start,count,after_enqueue,nullptr);
}
ResidentSearchResult CudaResidentSearch::run_impl(const Hash &pph,std::uint64_t timestamp,std::uint64_t daa,const Hash &target,std::uint64_t start,std::uint64_t count,const std::function<void(bool)> &after_enqueue,Walk*trace){
  if(!count||count>18432||start==UINT64_MAX||count>UINT64_MAX-start)throw std::invalid_argument("resident nonce range outside bounded nonwrapping interval");
  auto &p=*impl_;
  CUcontext cur_ctx=nullptr;
  if(cuCtxGetCurrent(&cur_ctx)!=CUDA_SUCCESS||cur_ctx!=p.ctx.value)
    check(cuCtxSetCurrent(p.ctx.value),"bind resident context on current thread");
  if((daa>=pom_v5_activation_daa)!=bool(p.v5))throw std::logic_error("resident pad/PoM era mismatch; v5 must be prepared explicitly");
  if(trace && (!p.v5||count!=1))throw std::invalid_argument("diagnostics require exactly one v5 walk");
  const auto route=resident_route(bool(p.v5),p.contiguous_weights,p.lockstep!=nullptr,bool(trace));
  const bool use_v5_2x=p.v5 && !route.lockstep2 && p.v5_2x_kernel && !trace &&
      std::getenv("NEXUS_CUDA_V5_2X")!=nullptr;
  const std::string_view chosen_kernel=route.lockstep2 ? p.lockstep->route_name :
      use_v5_2x ? "v5_fallback_2x" : route.kernel;
  if (!p.v5) p.ensure_v4_paths();
  else if (!route.lockstep2) p.ensure_folds(trace != nullptr);
  // The segmented v5 implementations read the weight folds on each step.
  // The contiguous walks load full tiles, and the v4 walk uses address metadata.
  if (!trace) p.set_fold_window(p.v5 && !route.lockstep2);
  Buffer trace_offsets,trace_states;
  if (trace) {
    trace_offsets.allocate(pom_v5_trace_offset_bytes, &PomVramBudget::trace_bytes);
    trace_states.allocate(pom_v5_trace_state_bytes, &PomVramBudget::trace_bytes);
  }
  auto bases=p.v5?p.v5->bases.ptr:p.bases.ptr;
  auto prefix=p.v5?p.v5->prefix.ptr:p.prefix.ptr;
  auto lut=p.v5?p.v5->lut.ptr:p.lut.ptr;
  auto tensors=p.v5?p.v5->tensor_count:p.tensor_count;
  auto *pinned_words=static_cast<std::uint64_t*>(p.resources.pinned_host);
  auto *pinned_sponge=pinned_words;
  auto *pinned_winner=pinned_words+25;
  if(!p.sponge_valid||p.cached_sponge_pph!=pph||p.cached_sponge_timestamp!=timestamp||p.cached_sponge_daa!=daa){
    const auto state=seed_sponge_state(pph,timestamp,daa);
    std::memcpy(pinned_sponge,state.data(),200);
    check(cuMemcpyHtoDAsync(p.sponge.ptr,pinned_sponge,200,p.resources.stream),"copy seed sponge");
    p.cached_sponge_pph=pph;
    p.cached_sponge_timestamp=timestamp;
    p.cached_sponge_daa=daa;
    p.sponge_valid=true;
  }
  const std::uint64_t none=UINT64_MAX;
  if(p.winner_dirty){
    check(cuMemsetD32Async(p.winner.ptr,0xFFFFFFFFu,2,p.resources.stream),"reset winner");
    p.winner_dirty=false;
  }
  constexpr std::uint64_t salt[4]={0x7C99D381176D4EC4ULL,0xC2E28E3E28118C36ULL,0xD496CE1B129B76CAULL,0x47CF0979FA580BCEULL};
  std::uint64_t words[4],targets[4],unused[4]{};for(unsigned i=0;i<4;++i){words[i]=le64(pph.data()+8*i)^salt[i];targets[i]=le64(target.data()+8*i);}
  std::uint32_t k=256,seed_h10=1,precomputed=1;
  auto folds=p.tile_folds?p.tile_folds->ptr:CUdeviceptr{};
  void *params[]={&bases,&prefix,&tensors,&p.tiles,&k,&words[0],&words[1],&words[2],&words[3],&unused[0],&unused[1],&unused[2],&unused[3],&timestamp,&targets[0],&targets[1],&targets[2],&targets[3],&start,&count,&lut,&p.shift,&p.reciprocal,&p.winner.ptr,&p.sponge.ptr,&seed_h10,&p.h10_seeds.ptr,&precomputed,&folds};
  check(cuEventRecord(p.resources.begin,p.resources.stream),"record resident launch");
  // Include seed preparation in the measured batch time. Stream ordering
  // makes its output visible without a host or device-wide synchronization.
  void *seed_params[]={&p.sponge.ptr,&start,&count,&p.h10_seeds.ptr};
  check(cuLaunchKernel(p.seed_kernel,static_cast<unsigned>((count+127)/128),1,1,128,1,1,0,p.resources.stream,seed_params,nullptr),"prepare H10 seeds");
  if(!p.v5) {
    void *path_params[]={&p.h10_seeds.ptr,&p.tiles,&p.reciprocal,&p.v4_paths->metadata.ptr,&count,&p.v4_paths->addresses.ptr};
    check(cuLaunchKernel(p.prepare_paths_kernel,static_cast<unsigned>((count+63)/64),1,1,64,1,1,0,p.resources.stream,path_params,nullptr),"prepare v4 tile addresses");
  }
  // Driver copies the argument values during launch; no per-batch heap storage is needed.
  std::array<void*,std::size(params)+5> launch_params{};
  auto extra_params=std::copy(std::begin(params),std::end(params),launch_params.begin());
  if(p.v5) {
    void *v5_params[]={&p.v5->spec.tiles,&p.v5->reciprocal,&p.v5->pad_steps,&trace_offsets.ptr,&trace_states.ptr};
    std::copy(std::begin(v5_params),std::end(v5_params),extra_params);
  } else {
    launch_params[28]=&p.v4_paths->metadata.ptr;
    launch_params[29]=&p.v4_paths->addresses.ptr;
  }
  if(route.lockstep2) {
    void *ls_params[] = {
      &p.contiguous_wbase, &p.tiles,
      &p.v5->pad.ptr, &p.v5->spec.tiles,
      &k,
      &words[0], &words[1], &words[2], &words[3],
      &targets[0], &targets[1], &targets[2], &targets[3],
      &start, &count,
      &p.reciprocal, &p.v5->reciprocal,
      &p.v5->pad_steps,
      &p.h10_seeds.ptr,
      &p.winner.ptr
    };
    const auto &variant=*p.lockstep;
    const auto blocks=static_cast<unsigned>((count+variant.nonces-1)/variant.nonces);
    check(cuLaunchKernel(variant.function,blocks,1,1,variant.threads,1,1,variant.shared_bytes,
                         p.resources.stream,ls_params,nullptr),variant.entry);
  } else {
    if (use_v5_2x) {
      check(cuLaunchKernel(p.v5_2x_kernel,static_cast<unsigned>((count+7)/8),1,1,128,1,1,24832,p.resources.stream,launch_params.data(),nullptr),"launch resident PoM v5_2x");
    } else {
      check(cuLaunchKernel(p.v5?p.v5_kernel:p.path_kernel,static_cast<unsigned>((count+3)/4),1,1,128,1,1,p.v5?12416:8320,p.resources.stream,launch_params.data(),nullptr),"launch resident PoM");
    }
  }
  *pinned_winner=none;
  check(cuMemcpyDtoHAsync(pinned_winner,p.winner.ptr,8,p.resources.stream),"read winning nonce");
  check(cuEventRecord(p.resources.end,p.resources.stream),"record resident completion");
  if(after_enqueue){
    const auto status=cuEventQuery(p.resources.end);
    if(status!=CUDA_SUCCESS&&status!=CUDA_ERROR_NOT_READY)check(status,"resident completion query");
    after_enqueue(status==CUDA_ERROR_NOT_READY);
  }
  // The enqueue callback can close admission immediately. AI handoff still
  // drains this batch before releasing the pad or reusing the GPU.
  check(cuEventSynchronize(p.resources.end),"wait for resident batch completion");
  float elapsed=0;check(cuEventElapsedTime(&elapsed,p.resources.begin,p.resources.end),"resident kernel elapsed");
  const std::uint64_t found=*pinned_winner;
  if(found!=none){
    p.winner_dirty=true;
    if(found<start||found-start>=count)throw std::runtime_error("resident GPU returned out-of-range nonce");
  }
  if(trace){trace->offsets.resize(walk_steps);trace->states.resize(walk_steps+1);
    check(cuMemcpyDtoH(trace->offsets.data(),trace_offsets.ptr,walk_steps*8),"read v5 diagnostic offsets");
    check(cuMemcpyDtoH(trace->states.data(),trace_states.ptr,(walk_steps+1)*tile_bytes),"read v5 diagnostic states");}
  // Count only completed launches. Availability never implies selection.
  if(trace) ++p.trace_batches;
  else {if(route.lockstep2) ++p.x2_batches; else ++p.fallback_batches; p.completed_nonces+=count;}
  const auto now=std::chrono::steady_clock::now();
  if(p.last_kernel!=chosen_kernel || p.last_reason!=route.reason || now-p.route_report>=std::chrono::seconds(5)) {
    std::cout<<"POM_KERNEL_ROUTE kernel="<<chosen_kernel<<" reason="<<route.reason
             <<" contiguous_weights="<<(p.contiguous_weights?"true":"false")
             <<" batch="<<count<<" kernel_ms="<<elapsed
             <<" completed_x2_batches="<<p.x2_batches<<" completed_fallback_batches="<<p.fallback_batches
             <<" completed_trace_batches="<<p.trace_batches<<" completed_search_nonces="<<p.completed_nonces
             <<" scope=solver_instance\n"<<std::flush;
    p.last_kernel=chosen_kernel;
    p.last_reason=route.reason;
    p.route_report=now;
  }
  return {found==none?std::nullopt:std::optional(found),count,elapsed};
}
}
