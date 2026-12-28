#!/bin/sh
# Builds EHCIOWN.COM (needs clang, ld.lld and objcopy)
set -e
cd "$(dirname "$0")"
clang -target i386-linux-gnu -c ehciown.S -o ehciown.o
ld.lld -m elf_i386 --image-base=0 -Ttext=0x100 -o ehciown.elf ehciown.o
objcopy -O binary -j .text ehciown.elf EHCIOWN.COM
rm -f ehciown.o ehciown.elf
