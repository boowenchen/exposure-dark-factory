#!/bin/sh
# svc.sh <tag> : (re)start service for tag using env in /tmp/v4/c/<tag>.env, pinned 0,1
T=$1; D=/tmp/v4/c/$T.d; mkdir -p $D
[ -f $D/pid ] && kill -9 $(cat $D/pid) 2>/dev/null; sleep 0.3
. /tmp/v4/c/$T.env
env DATA_DIR=$D PORT=$PORT WRITE_TIMING=1 $EXTRA setsid taskset -c 0,1 ${BIN:-/tmp/v4/exposure4b} >>$D/log 2>&1 &
echo $! > $D/pid
until curl -s -o /dev/null localhost:$PORT/health; do sleep 0.05; done
