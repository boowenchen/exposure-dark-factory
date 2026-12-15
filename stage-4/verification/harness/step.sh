#!/bin/sh
# step.sh <tag> <test> ; PORT/EXTRA from <tag>.env
T=$1; TEST=$2; . /tmp/v4/c/$T.env; D=/tmp/v4/c/$T.d
rm -rf $D; /tmp/v4/c/svc.sh $T
cd /srv/df/workspace/seats/verifier/stage-4/verification
EXPOSURE_URL=http://localhost:$PORT EXPOSURE_PIDFILE=$D/pid EXPOSURE_RESTART_CMD="/tmp/v4/c/svc.sh $T" LAT_SOFT=1 taskset -c 2,3 python3 -m pytest -q -p no:cacheprovider -x $TEST >$D/test.out 2>&1
echo "exit $?"; tail -3 $D/test.out
echo "compactions: $(grep -c 'snapshot timing trigger=background' $D/log)"; ls -l $D | grep state
grep "startup phase=\(open_app_ready\|wal_tail\)" $D/log | cut -c1-200
kill -9 $(cat $D/pid)
