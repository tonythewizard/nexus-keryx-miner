#include "keryx/nexus/platform/shared_library.hpp"

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace keryx::nexus::platform {
#ifdef __linux__
namespace {
// OpenCL C loader types and query IDs from Khronos cl.h and cl_ext.h.
// Loading at runtime keeps OpenCL optional for Vulkan-only installations.
using Platform = struct _cl_platform_id *;
using Device = struct _cl_device_id *;
using ClInt = std::int32_t;
using ClUint = std::uint32_t;
using ClUlong = std::uint64_t;
using GetPlatforms = ClInt (*)(ClUint, Platform *, ClUint *);
using GetDevices = ClInt (*)(Platform, ClUlong, ClUint, Device *, ClUint *);
using GetInfo = ClInt (*)(Device, ClUint, std::size_t, void *, std::size_t *);

constexpr ClInt device_not_found = -1;
constexpr ClUlong device_type_gpu = 1 << 2;
constexpr ClUint vendor_id = 0x1001;
constexpr ClUint max_allocation = 0x1010;
constexpr ClUint global_memory = 0x101f;
constexpr ClUint extensions = 0x1030;
constexpr ClUint pci_bus_info = 0x410f;
constexpr ClUint import_handle_types = 0x204f;
constexpr ClUint opaque_fd = 0x2060;
constexpr ClUint dma_buf = 0x2067;

struct PciInfo { ClUint domain, bus, device, function; };

std::string pci_name(PciInfo pci) {
  std::ostringstream name;
  name << "pci:" << std::hex << std::setfill('0')
       << std::setw(4) << pci.domain << ':' << std::setw(2) << pci.bus
       << ':' << std::setw(2) << pci.device << '.' << pci.function;
  return name.str();
}

template <typename T>
T load_symbol(void *library, const char *name) {
  auto symbol = reinterpret_cast<T>(library_symbol(library, name));
  if (!symbol) throw std::runtime_error(std::string("OpenCL loader missing ") + name);
  return symbol;
}

template <typename T>
T read_info(GetInfo get_info, Device device, ClUint key) {
  T value{};
  if (get_info(device, key, sizeof(value), &value, nullptr) != 0)
    throw std::runtime_error("OpenCL device capability query failed");
  return value;
}

bool has_extension(std::string_view list, std::string_view extension) {
  while (!list.empty()) {
    const auto end = list.find(' ');
    if (list.substr(0, end) == extension) return true;
    if (end == std::string_view::npos) break;
    list.remove_prefix(end + 1);
  }
  return false;
}
}
#endif

int probe_opencl_device(std::string_view identity) {
#ifndef __linux__
  (void)identity;
  std::cerr << "OpenCL PCI probe is available on Linux\n";
  return 78;
#else
  try {
    if (!identity.starts_with("pci:") || identity.size() != 16)
      throw std::runtime_error("OpenCL probe requires pci:dddd:bb:ss.f");

    std::unique_ptr<void, decltype(&close_library)> loader(open_library("libOpenCL.so.1"), close_library);
    if (!loader) throw std::runtime_error("OpenCL ICD loader libOpenCL.so.1 is unavailable");
    const auto platforms = load_symbol<GetPlatforms>(loader.get(), "clGetPlatformIDs");
    const auto devices = load_symbol<GetDevices>(loader.get(), "clGetDeviceIDs");
    const auto info = load_symbol<GetInfo>(loader.get(), "clGetDeviceInfo");

    ClUint count = 0;
    if (platforms(0, nullptr, &count) != 0 || count == 0 || count > 256)
      throw std::runtime_error("No usable OpenCL platform");
    std::vector<Platform> platform_list(count);
    if (platforms(count, platform_list.data(), nullptr) != 0)
      throw std::runtime_error("Cannot enumerate OpenCL platforms");
    Device selected = nullptr;
    for (auto platform : platform_list) {
      const auto status = devices(platform, device_type_gpu, 0, nullptr, &count);
      if (status == device_not_found || (status == 0 && count == 0)) continue;
      if (status != 0 || count > 256)
        throw std::runtime_error("OpenCL GPU enumeration failed");
      std::vector<Device> candidates(count);
      if (devices(platform, device_type_gpu, count, candidates.data(), nullptr) != 0)
        throw std::runtime_error("Cannot list OpenCL GPUs");
      for (auto candidate : candidates) {
        if (read_info<ClUint>(info, candidate, vendor_id) != 0x1002) continue;
        PciInfo pci{};
        if (info(candidate, pci_bus_info, sizeof(pci), &pci, nullptr) != 0 ||
            pci_name(pci) != identity) continue;
        if (selected) throw std::runtime_error("Multiple OpenCL ICD devices match the PCI identity; select one ICD");
        selected = candidate;
      }
    }
    if (!selected) throw std::runtime_error("No AMD OpenCL GPU exposes that PCI identity");

    const auto memory = read_info<ClUlong>(info, selected, global_memory);
    const auto max_buffer = read_info<ClUlong>(info, selected, max_allocation);
    std::size_t size = 0;
    if (info(selected, extensions, 0, nullptr, &size) != 0 || size < 1 || size > 65536)
      throw std::runtime_error("Cannot query OpenCL extensions");
    std::string extension_list(size, '\0');
    if (info(selected, extensions, size, extension_list.data(), nullptr) != 0 ||
        extension_list.back() != '\0')
      throw std::runtime_error("Cannot read OpenCL extensions");
    extension_list.pop_back();

    std::vector<ClUint> handles;
    if (has_extension(extension_list, "cl_khr_external_memory")) {
      if (info(selected, import_handle_types, 0, nullptr, &size) != 0 ||
          size % sizeof(ClUint) != 0 || size > 1024)
        throw std::runtime_error("Cannot query OpenCL external-memory handles");
      handles.resize(size / sizeof(ClUint));
      if (size && info(selected, import_handle_types, size, handles.data(), nullptr) != 0)
        throw std::runtime_error("Cannot read OpenCL external-memory handles");
    }
    std::cout << "{\"event\":\"OPENCL_DEVICE_PROBE\",\"pci\":\"" << identity
              << "\",\"global_bytes\":" << memory << ",\"max_allocation_bytes\":" << max_buffer
              << std::boolalpha
              << ",\"opaque_fd_import\":" << (std::find(handles.begin(), handles.end(), opaque_fd) != handles.end())
              << ",\"dma_buf_import\":" << (std::find(handles.begin(), handles.end(), dma_buf) != handles.end())
              << "}\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "OPENCL_DEVICE_PROBE=BLOCKED " << error.what() << '\n';
    return 78;
  }
#endif
}
}
