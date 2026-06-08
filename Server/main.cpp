//this is the server side of the c2 engine crazy right
//listens for the agents check-ins, prints the hostname, sends noop back

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
#else
    #include <sys/socket.h>
    #include <arpa/inet.h>
    #include <unistd.h>
#endif

#include <cstdio>
#include <cstring>
#include "net.h"


static const uint16_t LISTEN_PORT = 4444;

//platform_int()---------------------------------------------
bool platform_init(){
#ifdef _WIN32
    WSAData wsa;
    if (WSAStartup(MAKEWORD(2,2), &wsa) != 0)
    {
        printf("[!] WSAStartup failed\n");
        return false;
    }
#endif
    return true;
}

void platform_close_socket(socket_t sock){
    #ifdef _WIN32
        closesocket(sock);
    #else
        close(sock);
    #endif
}

//handle_client------------------------------------------------
//called once per agent connection
//Reads one frame, Handles it, sends a response, closes the connection

void handle_client(socket_t client, const char* client_ip){
    printf("[+] connection from %s\n", client_ip);

    MsgType msg_type;
    uint8_t* buf = nullptr;
    uint32_t len = 0;

    //Read ine frame from one agent
    if (!recv_frame(client, msg_type, buf, len))
    {
        printf("[!] recv_frame failed from %s\n", client_ip);
        platform_close_socket(client);
        return;
    }
    
    //dispatch on what we need

    switch (msg_type)
    {
    case MsgType::CHECKIN:
        //buf contains the hostname string, len is the length
        //It is NOT Null terminated \0 - we print exactly len bytes
        printf("[+] CHECKIN from %s - hostname: %.*s\n", client_ip, (int)len, (char*)buf); //so basically the useless gibberish you see %.*s means something useful 
        //what it does it make sure that when the program is printing the hostname it doesn't print all those extra garbage in your ram :) trash analogy i know

        //send NOOP - no payload, jsut the 5 byte Header
        if (!send_frame(client, MsgType::NOOP, nullptr, 0))
        {
            printf("[!] failed to send NOOP\n");
        }else
        {
            printf("[+] NOOP sent\n");
        }
        break;
    case MsgType::TASK:
        //Agent is sending command output
        printf("[*]RESULT from %s:\n%.*s\n", client_ip, (int)len, (char*)buf);
        break;
    default:
        printf("[!] Unknown message type: 0x%02x\n", (uint8_t)msg_type);
        break;
    }
    //Always free the buffer recv_frame allocated 
    //i said this before no GC is crazy
    //with great power comes great responsibility type shi
    delete[]buf;
    platform_close_socket(client);
}

//sorry for all this demarcations it's good for code readability
//main-----------------------------------------------
int main(){
    if (!platform_init()) return 1;

    //create a listening socket
    socket_t listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener == INVALID_SOCK)
    {
        printf("[!] socket() failed\n");
        return 1;
    }
    
    //SO_REUSEADDR - if the server crashes and restarts, the port is still in TIME_WAIT state and bind() would fail without option
    //This tells the OS: "let us reuse the port immediately"

    int opt = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));

    //bind - attach the socket to a local port
    struct sockaddr_in addr;
    memset(&addr,0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(LISTEN_PORT);
    addr.sin_addr.s_addr = INADDR_ANY; //Accept connection on the interface

    if (bind(listener, (struct sockaddr*)&addr, sizeof(addr)) != 0)
    {
        printf("[!] bind() failed - is port %d already in use?\n", LISTEN_PORT);
        platform_close_socket(listener);
        return 1;
    }
    
    //listen - mark the socket as passive (accepting connections)
    //The '5' is the backlog - how many pending connections the OS queues
    //before refusing new ones. 5 is fine for a single agent test

    if (listen(listener, 5) != 0)
    {
        printf("[!] listen() failed\n");
        platform_close_socket(listener);
        return 1;
    }
    
    printf("[*] Server listening on port %d\n", LISTEN_PORT);

    //Accept loop - runs forever, handles one Agent at a time

    while (true)
    {
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);

        //the accept() blocks here until an agent connects
        //returns a NEW socket just for the client - listener stays open

        socket_t client = accept(listener, (struct sockaddr*)&client_addr, &client_len);

        if (client == INVALID_SOCK)
        {
            printf("[!] accept() failed\n");
            continue; //don't die - keep listening

        }
        
        //convert the client's IP from binary to string
        char client_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &client_addr.sin_addr, client_ip, sizeof(client_ip));

        handle_client(client, client_ip);
        //After handle_client() returns, loop back and wait for the next agent
    }
    
    platform_close_socket(listener);
    return 0;

    //You may think ohh wait he just copied AI but i can explain every ounce of this code soo... if you have a question just hit me up

}