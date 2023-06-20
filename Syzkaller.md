To run syzkaller on an Ubuntu Virtual Machine running on Windows host, following is a list of steps:

# Setup
Generic instructions on how to set up Linux kernel fuzzing with syzkaller

## Download Go

To run syzkaller, `Go version 1.19+` is required. To install the latest go release, make sure that any previous go version does not exist.

Run command `go version` and see if the version is not 1.19+ then delete this version before installing the new one.

Run command `which go` to find the go folder location. Remove the folder with command `sudo rm -rf /path/to/folder/go`. 
You can check this if `go version` command specifies no language version.

Now re-install go using command 

     wget https://dl.google.com/go/go1.20.5.linux-amd64.tar.gz

     tar -C /usr/local -xzf go1.20.5.linux-amd64.tar.gz
     
     export GOROOT=`pwd`/go

     export PATH=$GOROOT/bin:$PATH

Check the correct go version is installed using command `go version`.

## Clone syzkaller

To clone syzkaller use the following commands

      git clone https://github.com/google/syzkaller

      cd syzkaller  

      make

## Build syzkaller

Move to the syzkaller directory using `cd syzkaller` and run the `make` command.

On running make command, the terminal displays an output log, gets stuck for a few minutes and then closes the terminal. It also keeps my machine stuck.

I have tried to run the syz-env script in tools folder. It initiates a new env from where I don't know how to run the make command.

***

Following link provide the generic instructions on how to setup Linux Kernel fuzzing using syzkaller:
https://github.com/google/syzkaller/blob/master/docs/linux/setup.md#install

