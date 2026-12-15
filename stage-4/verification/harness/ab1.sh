#!/bin/sh
# ab1.sh <label> <binary> <port>
L=$1; B=$2; P=$3; D=/tmp/v4/c/ab_$L; rm -rf $D; mkdir -p $D
DATA_DIR=$D PORT=$P WRITE_TIMING=0 setsid taskset -c 0,1 $B >$D/log 2>&1 & echo $! > $D/pid
until curl -s -o /dev/null localhost:$P/health; do sleep 0.05; done
grep -E "^full|^some" /proc/pressure/memory > $D/psi_before; grep -E "SwapFree|SwapTotal" /proc/meminfo > $D/swap_before
vmstat 1 > $D/vm.log & V=$!
cd /srv/df/workspace/seats/verifier/stage-4/verification
EXPOSURE_URL=http://localhost:$P taskset -c 2,3 python3 -m pytest -q -p no:cacheprovider -s test_volume3.py -k burst_50 >$D/test.out 2>&1; R=$?
kill $V; grep -E "^full|^some" /proc/pressure/memory > $D/psi_after; grep -E "SwapFree" /proc/meminfo > $D/swap_after
RSS=$(grep VmHWM /proc/$(cat $D/pid)/status | awk '{print $2}')
kill -9 $(cat $D/pid)
python3 - $D $R $RSS $L <<'P'
import sys,re,json
D,R,RSS,L=sys.argv[1:5]
t=open(D+'/test.out').read()
m=re.search(r'BURST (\d+) (\{.*\})',t)
mx={}
if m:
    for k,v in json.loads(m.group(2)).items(): mx[k]=v['max'] if isinstance(v,dict) else None
    n=m.group(1)
else:
    n='?'
    mx={k:float(x) for k,x in re.findall(r'(b-[a-z_-]+) took ([0-9.]+)s',t)}
vm=[l.split() for l in open(D+'/vm.log') if l.strip() and l.split()[0].isdigit()]
si=sum(int(x[6]) for x in vm); so=sum(int(x[7]) for x in vm)
f=lambda p:[l for l in open(D+'/'+p) if l.startswith('full')][0].split('total=')[1].strip()
print(L,'exit',R,'reqs',n,'RSSMB',int(RSS)//1024,'si_sum',si,'so_sum',so,'psi_full_total_us',f('psi_before'),'->',f('psi_after'),'swapfree',open(D+'/swap_before').read().split()[1] if False else '')
print('  max ms',{k:round(v) for k,v in sorted(mx.items()) if k.startswith('b-as_of') or v>500})
P
