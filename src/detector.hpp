#pragma once
#include "core.hpp"
#include <optional>
namespace cw {
constexpr size_t detectorMaxRows=20000;
struct DetectedPacket{Mac mac{};uint32_t source=0;unsigned sourcePort=0,length=0;SYSTEMTIME time{};};
std::optional<Mac> decode_magic(const uint8_t*,size_t);
class PacketListener{
    SOCKET socket_=INVALID_SOCKET;
public:
    PacketListener()=default;~PacketListener(){close();}
    PacketListener(const PacketListener&)=delete;PacketListener& operator=(const PacketListener&)=delete;
    uint16_t open(uint16_t port,uint32_t local=0);
    void close()noexcept;
    SOCKET socket()const{return socket_;}
    // 0 no pending datagram, 1 accepted, 2 discarded, negative socket error.
    int receive(DetectedPacket&);
};
}
