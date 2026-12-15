#!/bin/sh
T=$1; . /tmp/v4/c/$T.env; D=/tmp/v4/c/$T.d
rm -rf $D; /tmp/v4/c/svc.sh $T
cd /srv/df/workspace/seats/verifier/stage-4/verification
EXPOSURE_URL=http://localhost:$PORT HIST_DAYS=180 VOL_OUT=$D/vol.json taskset -c 2,3 python3 -m pytest -q -p no:cacheprovider -s test_volume4.py::test_full_volume_with_known_reads >$D/test.out 2>&1
echo "exit $?"; tail -25 $D/test.out | cut -c1-220
echo "compactions: $(grep -c "snapshot timing trigger=background" $D/log)"; grep "snapshot timing" $D/log | sed "s/.*timing //" | tr "\n" " "; echo
grep -c "background compaction deferred" $D/log
echo rss_kb=$(grep VmHWM /proc/$(cat $D/pid)/status)
kill -9 $(cat $D/pid)
