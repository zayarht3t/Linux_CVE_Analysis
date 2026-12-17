#!/bin/bash
set -e

DIR="$(cd "$(dirname "$0")" && pwd)"

qemu-system-x86_64 \
    -m 2048M \
    -smp 1 \
    -cpu qemu64 \
    -accel tcg \
    -kernel "$DIR/linux/arch/x86/boot/bzImage" \
    -initrd "$DIR/initramfs.cpio.gz" \
    -append "console=ttyS0 loglevel=7 nokaslr kasan_multi_shot kasan.fault=report panic_on_warn=0" \
    -virtfs local,path="$DIR/shared",mount_tag=hostshare,security_model=none,id=hostshare \
    -nographic \
    -no-reboot \
    -nic none \
    -s