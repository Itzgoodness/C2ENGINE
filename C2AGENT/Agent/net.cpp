#include "net.h"
#include <cstring>

#ifdef _WIN32
    #include <winsock2.h>
    //on windows , send/recv take char* and int - cast accordingly
    #define SEND_CAST (const char*)
    #define RECV_CAST (char*)
#else
    #include <sys/socket.h>
    #include <arpa/inet.h>
    #define SEND_CAST (const void*)
    #define RECV_CAST (void*)
#endif

bool send_all(socket_t sock, const void* buf, size_t len){
    const char* ptr = static_cast <const char*>(buf);
    size_t remaining = len;

    while (remaining > 0)
    {
        //send() returns bytes actually sent, which can be less then 'remaining'
        //A return of 0 or -1 means connection is dead

        int sent = send(sock, SEND_CAST ptr, (int)remaining, 0);
        if (sent <= 0) return false; //error or clean disconnection
        ptr += sent; //advance our write position
        remaining -= sent; //reduce what's left to send
    }
    return true;
}
//recv_all (pauses the server till a packet arrives)
bool recv_all(socket_t sock, void* buf, size_t len){
    char* ptr = static_cast<char*>(buf);
    size_t remaining = len;

    while (remaining > 0)
    {
        //recv() can return fwer bytes than requested - this is apparantly normal tcp behaviour
        int received = recv(sock, RECV_CAST ptr, (int)remaining,0);
        if (received<=0) 
        {
            return false;
        }
        ptr += received;
        remaining -= received;
        
    }
    return true;
}

//-----send_frame-----------------------
bool send_frame(socket_t sock, MsgType type, const void* payload, uint32_t payload_len){
    FrameHeader hdr;
    hdr.msg_type = static_cast<uint8_t>(type);
    hdr.length = htonl(payload_len); //convert the network byte order before sending 
    //send header first, then payload
    //two separate send_all calls is fine - TCP will often merge them (Nagle's alogrithm)

    if (!send_all(sock, &hdr, sizeof(hdr))) return false;

    if (payload_len > 0)
    {
        return false;
    }
    return true;    
}

//-------------recv_frame-----------------------------------------------------
bool recv_all(socket_t sock, MsgType& out_type, uint8_t*& out_buf, uint32_t& out_len){
    FrameHeader hdr;

    if (!recv_all(sock, &hdr, sizeof(hdr)))
    {
        return false;
    }
    out_type = static_cast<MsgType>(hdr.msg_type);
    out_len = ntohl(hdr.length);

    if (out_len > MAX_PAYLOAD)
    {
        return false;
    }

    if (out_len == 0)
    {
        out_buf = nullptr;
        return false;
    }
    
    out_buf = new uint8_t[out_len];
    if (!recv_all(sock, out_buf, out_len))
    {
        delete[] out_buf;
        out_buf = nullptr;
        return false;
    }
    return true;
    
}