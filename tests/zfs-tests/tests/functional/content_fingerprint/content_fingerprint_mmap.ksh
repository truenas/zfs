#!/bin/ksh -p
# SPDX-License-Identifier: CDDL-1.0
#
# This file and its contents are supplied under the terms of the
# Common Development and Distribution License ("CDDL"), version 1.0.
# You may only use this file in accordance with the terms of version
# 1.0 of the CDDL.
#
# A full copy of the text of the CDDL should have accompanied this
# source.  A copy of the CDDL is also available via the Internet at
# https://opensource.org/license/CDDL-1.0.
#

#
# Copyright (c) 2026, iXsystems, Inc.
#

. $STF_SUITE/tests/functional/content_fingerprint/content_fingerprint.kshlib

#
# DESCRIPTION:
#	The content fingerprint of a file is EAGAIN while any page of the file
#	is in the page cache, since a store through a mapping can change a
#	cached page without the data tree seeing it.  Files in snapshots are
#	exempt.
#
# STRATEGY:
#	1. Read the file with read(2) and sendfile(2), which leave no pages:
#	   the value stays available.
#	2. Map the file and read every page: EAGAIN until the pages are
#	   dropped, then the same value.
#	3. Map the file and change every page: EAGAIN, also after unmapping,
#	   until the pages are written back and dropped, then a new value.
#	4. Store past the end of a short file through a mapping and extend
#	   the file: EAGAIN while the page is cached, even after a sync.
#	5. Map and read the file in a snapshot: the value stays available and
#	   is that of the unchanged live file.
#

verify_runnable "global"

typeset fs=$TESTPOOL/$TESTFS
typeset file=$TESTDIR/mapped
typeset short=$TESTDIR/short
typeset snap=$fs@cfp_mmap

function cleanup
{
	cfp_unhold
	datasetexists $snap && destroy_dataset $snap
	rm -rf "${TESTDIR:?}"/*
}
log_onexit cleanup

log_assert "Cached pages make the content fingerprint EAGAIN"

log_must dd if=/dev/urandom of=$file bs=128k count=8 status=none
cfp_settle $file
typeset f0=$CFP

# 1. Reads that do not use the page cache.
log_must eval "cat $file >/dev/null"
log_must python3 -c '
import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY)
out = os.open("/dev/null", os.O_WRONLY)
os.sendfile(out, fd, 0, os.fstat(fd).st_size)' $file
cfp_expect $f0 $file

# 2. Clean pages.
cfp_hold $file r
cfp_expect EAGAIN $file
cfp_unhold
cfp_settle $file
[[ $CFP == $f0 ]] || log_fail "clean pages changed the fingerprint"

# 3. Dirty pages.
typeset s0=$(xxh128digest $file)
cfp_hold $file w
cfp_expect EAGAIN $file
cfp_unhold
cfp_expect EAGAIN $file
cfp_settle $file
[[ $(xxh128digest $file) != $s0 ]] || log_fail "the stores were lost"
[[ $CFP != $f0 ]] || log_fail "mapped stores kept the fingerprint"
typeset f1=$CFP

# 4. A store past the end of the file, then an extension.
log_must eval "printf '%0100d' 0 > $short"
cfp_synced $short
log_must content_fingerprint store $short 200 JUNK
cfp_expect EAGAIN $short
log_must truncate -s 8192 $short
log_must zpool sync $TESTPOOL
cfp_expect EAGAIN $short
cfp_settle $short

# 5. A file in a snapshot.
log_must zfs snapshot $snap
typeset sfile=$TESTDIR/.zfs/snapshot/${snap#*@}/${file##*/}
cfp_expect $f1 $sfile
cfp_hold $sfile r
cfp_expect $f1 $sfile
cfp_unhold

log_pass "Cached pages make the content fingerprint EAGAIN"
