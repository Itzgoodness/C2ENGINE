So this is a basic c2 engine (command to control)
if you want to run it use this command g++ -std=c++17 -I../shared main.cpp net.cpp -o agent on linux
g++ -std=c++17 -I..\shared main.cpp net.cpp -o agent.exe on windows

that's all the readme i got for you

ok so i added a detector 
g++ -std=c++17 main.cpp -lpcap -o detector to run it 
