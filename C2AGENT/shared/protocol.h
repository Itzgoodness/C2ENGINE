//protocol.h
//shared between the agent and the server for cross communication.
//Defines the wire format - every byte on the network comes from here.


#pragma once //Makes the preprocessor or compilor add this header file only once

#include <cstdint>//uint8_t, uint32_t - exact width types, never assume in size

//Message types 
//one byte on the wire. Fits in uint8_t (0-255)
//the receiver switches on this to know what the payload means

enum class MsgType : uint8_t {
    CHECKIN = 0x01, //Agent -> server: I'm alive give me work;
    TASK = 0x02, //Server -> Agent : "Here is a task for you"
    RESULT = 0x03, //Agent -> server : "Command run her's the output"
    NOOP = 0x04, //Server -> Agent : "Nothing to do go and sleep"
};

enum class AgentOS : uint8_t{
    OTHER = 0,
    WINDOWS = 1,
    LINUX = 2
};


/*--Frame header -------------------------------------------
This is what sits at the front of every TCP message
__attribute__((packed))/ #pragma pack tells the compiler
"no padding bytes between fields" - we need sizeof(FrameHeader) == 5 always*/


#pragma pack(push, 1)
struct FrameHeader{
    uint8_t msg_type; //one of the MsgType, cast to a uint8_t for the wire
    uint32_t length; //payload length in bytes , MUST be stored in network byte p.s use htonl() before writing, ntohl() after reading
};
#pragma pack(pop)
//sizeof(FrameHeader) is now guaranteed to have no padding and will give us the exact bytes for every message entering the agent

//-protocol constraints ---------------
constexpr uint32_t MAX_PAYLOAD = 1024*1024; // 1MB - reject anything larger this guards against malformed frames eating all your ram
