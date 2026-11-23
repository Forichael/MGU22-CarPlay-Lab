// 仅在独立实验总线上执行固件正常的 Service.ConnectAsync 客户端接口。
#define COMMONAPI_INTERNAL_COMPILATION
#include <string>
#include <CommonAPI/DBus/DBusFactory.hpp>
#include <CommonAPI/DBus/DBusAddressTranslator.hpp>
#include <CommonAPI/DBus/DBusProxy.hpp>
#include <CommonAPI/CallInfo.hpp>
#include <atomic>
#include <chrono>
#include <cxxabi.h>
#include <dlfcn.h>
#include <iostream>
#include <thread>

namespace v3 { namespace org { namespace bluez { namespace blueztypes { namespace types { struct Error; }}}}}
using Clock = std::chrono::steady_clock;
using Error = v3::org::bluez::blueztypes::types::Error;
using Reply = std::function<void(const CommonAPI::CallStatus&, const Error&)>;
using Connect = std::future<CommonAPI::CallStatus>(*)(void*, Reply, const CommonAPI::CallInfo*);
namespace abi = __cxxabiv1;

// 使用固件对象自己的 RTTI 查找公开接口子对象（支持虚基类）。
static void* service_interface(char* object, const abi::__class_type_info* type) {
    if (std::string(type->name()) == "N2v33org5bluez5bluez16ServiceProxyBaseE") return object;
    if (auto s = dynamic_cast<const abi::__si_class_type_info*>(type))
        return service_interface(object, s->__base_type);
    if (auto d = dynamic_cast<const abi::__vmi_class_type_info*>(type)) {
        for (unsigned i=0; i<d->__base_count; ++i) {
            auto& b = d->__base_info[i];
            auto off = b.__offset();
            if (b.__is_virtual_p()) off = *reinterpret_cast<ptrdiff_t*>(*reinterpret_cast<char**>(object)+off);
            if (auto hit=service_interface(object+off,b.__base_type)) return hit;
        }
    }
    return nullptr;
}

int main(int argc, char** argv) {
    if (argc != 3) return 1;
    auto library=dlopen(argv[1],RTLD_NOW|RTLD_GLOBAL);
    if (!library) { std::cerr << dlerror() << std::endl; return 2; }
    const std::string api="org.bluez.bluez.Service:v3_0";
    const std::string instance="lab.returntest";
    auto factory=CommonAPI::DBus::Factory::get();
    factory->init();
    CommonAPI::DBus::DBusAddressTranslator::get()->insert(
        "local:"+api+":"+instance,instance,"/lab/returntest","org.bluez.bluez.Service.v3_0");
    auto proxy=factory->createProxy("local",api,instance,std::string("session"));
    if (!proxy) { std::cerr<<"no proxy"<<std::endl; return 3; }
    for (int i=0; i<70 && !proxy->isAvailable(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    if (!proxy->isAvailable()) { std::cerr<<"proxy unavailable"<<std::endl; return 4; }
    auto& info=dynamic_cast<const abi::__class_type_info&>(typeid(*proxy));
    auto object=service_interface(static_cast<char*>(dynamic_cast<void*>(proxy.get())),&info);
    if (!object) return 5;
    // 生成的 ServiceProxyBase 接口。槽 2 同时引用 Connect 和 callMethodAsync；
    // 它不同于 devicemanager 外层代理包装的虚表。
    auto slots=*reinterpret_cast<void***>(object);
    if (std::string(argv[2])=="symbols") {
        Dl_info entry{};
        for(int i=0;i<70 && dladdr(slots[i],&entry);++i)
            std::cout<<i<<" "<<std::hex<<reinterpret_cast<uintptr_t>(slots[i])-reinterpret_cast<uintptr_t>(entry.dli_fbase)<<std::dec<<std::endl;
        std::_Exit(0);
    }
    auto fn=reinterpret_cast<Connect>(slots[2]);
    Dl_info target{};
    if (!dladdr(reinterpret_cast<void*>(fn), &target)) return 8;
    std::cerr<<"interface slot (ELF) "<<std::hex
             <<reinterpret_cast<uintptr_t>(fn)-reinterpret_cast<uintptr_t>(target.dli_fbase)
             <<std::dec<<std::endl;
    auto start=Clock::now(); std::atomic<int> count{0};
    CommonAPI::CallInfo budget(10000);
    auto future=fn(object,[&](const CommonAPI::CallStatus& status,const Error& error){
        auto elapsed=std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now()-start).count();
        // 两版 cbConnect 实际读取 BlueZ 枚举值的位置。
        std::cout<<"REPLY "<<int(status)<<" "<<unsigned(reinterpret_cast<const unsigned char*>(&error)[8])<<" "<<elapsed<<std::endl;
        ++count;
    },&budget);
    if (future.wait_for(std::chrono::seconds(16))!=std::future_status::ready) {std::cerr<<"no future"<<std::endl;return 6;}
    auto result=future.get();
    std::this_thread::sleep_for(std::chrono::milliseconds(std::string(argv[2])=="late"?2000:150));
    std::cout<<"FINAL "<<int(result)<<" "<<count.load()<<std::endl;
    std::_Exit(count==1?0:7);
}
