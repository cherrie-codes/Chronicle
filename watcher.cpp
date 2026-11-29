#include<iostream>
#include <unistd.h>
#include <sys/wait.h>
int main(){
pid_t pid = fork();
if(pid==0){
execl("./hello","./hello",nullptr);
} else{
int status;
waitpid(pid, &status,0);
std::cout << "Child Finished" << std::endl;
}
}
