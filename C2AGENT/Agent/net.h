#pragma once 

#ifdef _WIN32
    #include <winsock2.h>
    using socket_t = SOCKET; //windows uses SOCKET (unsigned)
    #define INVALID_SOCK INVALID_SOCKET
#else
    #include <sys/socket.h>
    #include <unistd.h>
    using socket_t = int; //fortunately POSIX(PORTABLE OPERATING SYSTEM INTERFACE) uses -1 == for failed connections and 0 == for a successful connection
    #define INVALID_SOCK (-1)
#endif


#include "protocol.h"
#include "crypt.h"
#include "http.h"

//send_all - keeps calling send() until all 'len' bytes are sent or error.
//Returns true if success, false if the connection drops mid send

bool send_all(socket_t sock, const void* buf, size_t len);

//recv_all - Keeps calling recv until all 'len' bytes arrive or error
//Returns true on success, false on disconnect or error
 
bool recv_all(socket_t sock, void* buf, size_t len);

//send frame - serialize a MsgType + Payload into a FrameHeader and sends both

bool send_frame(socket_t sock, MsgType out_type, const void* payload, uint32_t payload_len);

//recv_frame - reads FrameHeader, validates it, allocates a buffer, reads payload
//Caller owns the returned buffer(delete[] it). Returns nullptr on error
//'out_type and 'out_len' are filled in on success

bool recv_frame(socket_t sock, MsgType& out_type, uint8_t*& out_buf, uint32_t& out_len);


