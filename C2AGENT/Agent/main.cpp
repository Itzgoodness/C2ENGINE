#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h> //windows inet_pton()
#else
    #include <arpa/inet.h>
    #include <sys/socket.h>
    #include <unistd.h>
#endif


#include <cstdio> //printf() in cpp
#include <cstring> //memset() in cpp
#include "net.h"

// -----config ------
//right now the following is hardoded sha soooo.......---------------------
static const char*  C2_HOST = "127.0.0.1";
static const uint16_t C2_PORT = 4444;
static const int BEACON_SLEEP = 5;
//-------------------------------------------------------------------------

//platform init
//on windows you must call WSAStartup before any socket call.
//on Linux/macos, nothing is needed - sockets are just file descriptors
//returns false if init fails
bool platform_init() {
    #ifdef _WIN32
    WSADATA wsa;
    //WSAStartup(version, &wsadata)
    //MAKEWORD(2,2) requires winstock 2.2 the standard since windows 98
    //returns 0 if successful, an error code if it fails

    int err = WSAStartup(MAKEWORD(2,2), &wsa);
    if (err != 0)
    {
        printf("WSAStartup failed: %d\n, err")
    }
    
}