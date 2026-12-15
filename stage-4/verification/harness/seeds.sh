#!/bin/sh
T=$1; shift; . /tmp/v4/c/$T.env; D=/tmp/v4/c/$T.d
rm -rf $D; /tmp/v4/c/svc.sh $T
cd /srv/df/workspace/seats/verifier/stage-4/verification
EXPOSURE_URL=http://localhost:$PORT EXPOSURE_PIDFILE=$D/pid EXPOSURE_RESTART_CMD="/tmp/v4/c/svc.sh $T" taskset -c 2,3 python3 -m pytest -q -p no:cacheprovider "$@" >$D/test.out 2>&1
echo "exit $?"; tail -4 $D/test.out | cut -c1-300
echo "compactions: $(grep -c 'snapshot timing trigger=background' $D/log) restarts: $(grep -c 'startup phase=health_ready' $D/log) deferred: $(grep -c 'compaction deferred' $D/log)"
kill -9 $(cat $D/pid)
