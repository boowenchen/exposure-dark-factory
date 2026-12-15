#!/bin/sh
cd /tmp/v4/c
for i in 1 2 3; do
 for x in "s4_$i /tmp/v4/exposure10 18640" "s3_$i /tmp/exposure-prev/exposure3 18641"; do
  set -- $x
  echo "-- $1 uptime: $(uptime | sed 's/.*load/load/')"
  /srv/df/ops/heavy timeout 300 ./ab1.sh $1 $2 $3 2>&1 | tail -4
 done
done
echo ALLDONE
