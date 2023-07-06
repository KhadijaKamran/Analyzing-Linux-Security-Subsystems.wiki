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

I have tried to run the syz-env script in tools folder using `sudo ./tools/syz-env`. It initiates a new env from where when I run the make command, I get the following error:

syz-env🈴 make

warning: Not a git repository. Use --no-index to compare two paths outside a working tree

fatal: detected dubious ownership in repository at '/syzkaller/gopath/src/github.com/google/syzkaller'
To add an exception for this directory, call:

	git config --global --add safe.directory /syzkaller/gopath/src/github.com/google/syzkaller

fatal: detected dubious ownership in repository at '/syzkaller/gopath/src/github.com/google/syzkaller'
To add an exception for this directory, call:

	git config --global --add safe.directory /syzkaller/gopath/src/github.com/google/syzkaller

go list -f '{{.Stale}}' ./sys/syz-sysgen | grep -q false || go install ./sys/syz-sysgen

error obtaining VCS status: exit status 128
	Use -buildvcs=false to disable VCS stamping.

error obtaining VCS status: exit status 128
	Use -buildvcs=false to disable VCS stamping.
make: *** [Makefile:155: descriptions] Error 1

### It works
So I run the `git config --global --add safe.directory /syzkaller/gopath/src/github.com/google/syzkaller` and the make command works yayyyy.

Here is the output log
![image](https://github.com/KhadijaKamran/Analyzing-Linux-Security-Subsystems/assets/46638501/ce292b92-3241-42dd-b302-95bc90b7fb82)


***

# configurations in the .config file

https://github.com/google/syzkaller/blob/master/docs/linux/kernel_configs.md

Configured all apart from the following:

* CONFIG_DEBUG_INFO=y
* CONFIG_REFCOUNT_FULL=y

## Change the configuration name 

Yes, you can change the name of the configured kernel when building the Linux kernel. The kernel name is typically determined by the EXTRAVERSION variable in the kernel's Makefile. By modifying this variable, you can customize the name of the resulting kernel.
Inside the Makefile, look for the line that defines the EXTRAVERSION variable. It usually appears near the top of the file. By default, it is set to an empty string (EXTRAVERSION = ).

Assign a custom name to the EXTRAVERSION variable. For example, you can set it to a specific name or a combination of letters, numbers, and symbols. For instance:

make
Copy code
EXTRAVERSION = -mycustomkernel
Save the changes to the Makefile and exit the text editor.
To change the name of the configured kernel, follow these steps:

Open a terminal and navigate to the directory where you have the Linux kernel source code.

Locate the Makefile in the kernel source code directory. Use a text editor to open the Makefile. For example:

## make the kernel
After the configuration when I run make -j7, I get warnings and error. After using sudo su,





Following link provide the generic instructions on how to setup Linux Kernel fuzzing using syzkaller:
https://github.com/google/syzkaller/blob/master/docs/linux/setup.md#install

