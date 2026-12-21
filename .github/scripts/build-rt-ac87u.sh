#!/bin/bash
# Build the RT-AC87U (RT-AC87R) firmware in an ubuntu:20.04 container, the
# release the Asuswrt-Merlin build wiki recommends.
#
# Expects the asuswrt-merlin.ng checkout in /work/src and the
# Asuswrt-Merlin/am-toolchains checkout in /work/am-toolchains.  Runs as root
# to set the container up, then builds as an unprivileged user that owns the
# checkout (HOST_UID/HOST_GID).
set -euo pipefail

SRC=/work/src
TOOLCHAINS=/work/am-toolchains/brcm-arm-sdk
TOOLCHAIN=$TOOLCHAINS/hndtools-arm-linux-2.6.36-uclibc-4.5.3

export DEBIAN_FRONTEND=noninteractive
dpkg --add-architecture i386
apt-get update -qq
# Package list from the Asuswrt-Merlin "Compile Firmware from source using
# Ubuntu" wiki page, plus the i386 libraries the 32-bit toolchain needs.
apt-get install -y -qq \
	libtool-bin cmake libproxy-dev uuid-dev liblzo2-dev autoconf \
	autoconf-archive automake bash bison bzip2 diffutils file flex m4 g++ \
	gawk groff-base libncurses5-dev libtool libslang2 make patch perl \
	pkg-config shtool subversion tar texinfo zlib1g zlib1g-dev git gettext \
	libexpat1-dev libssl-dev cvs gperf unzip python2 python-is-python2 \
	libxml-parser-perl gcc-multilib g++-multilib libxml2-dev libncurses5 \
	mtd-utils libvorbis-dev autopoint autogen automake-1.15 sed \
	build-essential intltool libglib2.0-dev xutils-dev lib32z1-dev \
	lib32stdc++6 xsltproc gtk-doc-tools gengetopt \
	libc6:i386 zlib1g:i386 libstdc++6:i386 libelf1:i386 libgcc1:i386 \
	bc ca-certificates cpio fakeroot kmod python3 u-boot-tools wget xxd \
	xz-utils >/dev/null

# The build recipes rely on bash features in /bin/sh.
ln -sf bash /bin/sh

# The build adds /opt/brcm-arm/bin to PATH, and the toolchain's cc1 looks
# for libmpc through an RPATH under /projects/hnd/tools/linux.
ln -sfn "$TOOLCHAIN" /opt/brcm-arm
mkdir -p /projects/hnd/tools/linux
ln -sfn /opt/brcm-arm /projects/hnd/tools/linux/hndtools-arm-linux-2.6.36-uclibc-4.5.3

# The tracked toolchains symlink points to Merlin's own build machine.
ln -sfn "$TOOLCHAINS" "$SRC/release/src-rt-6.x.4708/toolchains"

groupadd -o -g "$HOST_GID" builder
useradd -o -m -u "$HOST_UID" -g "$HOST_GID" builder

# shellcheck disable=SC2016 # expanded by the builder's shell
su builder -c '
	set -e
	export PATH=$PATH:/opt/brcm-arm/bin
	# LnxDictPrep writes www/Lang_Hdr.txt through the C library: in the
	# default C locale of the container every non-ASCII language name becomes "?".
	export LANG=C.UTF-8 LC_ALL=C.UTF-8
	cd /work/src/release/src-rt-6.x.4708
	make rt-ac87u
'
