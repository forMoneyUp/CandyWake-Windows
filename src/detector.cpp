#include "detector.hpp"
#include <stdexcept>
namespace cw {
std::optional<Mac> decode_magic(const uint8_t* bytes,size_t length){
    if(!bytes||(length!=102&&length!=108))return {};
    for(size_t i=0;i<6;++i)if(bytes[i]!=0xff)return {};
    Mac mac{};std::copy_n(bytes+6,6,mac.begin());
    if((mac[0]&1)||std::none_of(mac.begin(),mac.end(),[](uint8_t b){return b!=0;}))return {};
    for(size_t i=6;i<102;++i)if(bytes[i]!=mac[(i-6)%6])return {};
    // Optional SecureOn bytes are never copied or stored.
    return mac;
}
uint16_t PacketListener::open(uint16_t port,uint32_t local){
    close();socket_=::socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
    if(socket_==INVALID_SOCKET)throw std::runtime_error("无法创建监听Socket");
    BOOL exclusive=TRUE;u_long nonblocking=1;sockaddr_in address{};address.sin_family=AF_INET;address.sin_port=htons(port);address.sin_addr.s_addr=htonl(local);
    if(setsockopt(socket_,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,reinterpret_cast<const char*>(&exclusive),sizeof exclusive)==SOCKET_ERROR||
       ioctlsocket(socket_,FIONBIO,&nonblocking)==SOCKET_ERROR||
       bind(socket_,reinterpret_cast<sockaddr*>(&address),sizeof address)==SOCKET_ERROR){
        int error=WSAGetLastError();close();throw std::runtime_error("监听失败，请检查端口是否占用或权限限制："+std::to_string(error));
    }
    int len=sizeof address;if(getsockname(socket_,reinterpret_cast<sockaddr*>(&address),&len)==SOCKET_ERROR){close();throw std::runtime_error("无法读取监听端口");}
    return ntohs(address.sin_port);
}
void PacketListener::close()noexcept{if(socket_!=INVALID_SOCKET){closesocket(socket_);socket_=INVALID_SOCKET;}}
int PacketListener::receive(DetectedPacket& result){
    if(socket_==INVALID_SOCKET)return -WSAENOTSOCK;
    std::array<uint8_t,109> data{};sockaddr_in from{};int len=sizeof from;
    int n=recvfrom(socket_,reinterpret_cast<char*>(data.data()),static_cast<int>(data.size()),0,reinterpret_cast<sockaddr*>(&from),&len);
    if(n==SOCKET_ERROR){int error=WSAGetLastError();return error==WSAEWOULDBLOCK?0:error==WSAEMSGSIZE?2:-error;}
    auto mac=decode_magic(data.data(),static_cast<size_t>(n));if(!mac)return 2;
    result.mac=*mac;result.source=ntohl(from.sin_addr.s_addr);result.sourcePort=ntohs(from.sin_port);result.length=static_cast<unsigned>(n);GetLocalTime(&result.time);return 1;
}
}
