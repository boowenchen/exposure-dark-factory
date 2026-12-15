#!/bin/sh
# usage: restart_time.sh <binary> <hist_days> ; loads history through the stage-4 volume test, kill -9, and times /health
# needs: EXPOSURE1/2/3_BIN not required. Uses ports 18610 and a fresh data dir. Run under /srv/df/ops/heavy.
BIN=${1:?binary}; DAYS=${2:-180}; D=/tmp/rt.$$; PORT=18610
mkdir -p $D
DATA_DIR=$D PORT=$PORT WRITE_TIMING=${WRITE_TIMING:-0} setsid taskset -c 0,1 $BIN >$D/log 2>&1 & echo $! > $D/pid
sleep 1
EXPOSURE_URL=http://localhost:$PORT HIST_DAYS=$DAYS LAT_SOFT=1 VOL_OUT=$D/vol.json taskset -c 2,3 python3 -m pytest -q -p no:cacheprovider -s test_volume4.py::test_full_volume_with_known_reads >$D/test.out 2>&1
echo "history test exit $? wal=$(du -sk $D | cut -f1)KB"
PYTHONPATH=. python3 worst_tail.py http://localhost:$PORT $D/state.json.wal
echo "files before kill:"; ls -l $D | grep -v "^total"; echo "compactions logged: $(grep -c "snapshot timing trigger=background" $D/log)"; kill -9 $(cat $D/pid); sleep .5
s=$(date +%s.%N)
DATA_DIR=$D PORT=$PORT WRITE_TIMING=${WRITE_TIMING:-0} setsid taskset -c 0,1 $BIN >>$D/log 2>&1 & echo $! > $D/pid
until curl -s -o /dev/null localhost:$PORT/health; do sleep 0.05; done
e=$(date +%s.%N); echo "ready after $(echo "$e - $s" | bc) s"
[ -n "$SHOW_LOG" ] && tail -n 25 $D/log | cut -c1-200
kill $(cat $D/pid); rm -rf $D
