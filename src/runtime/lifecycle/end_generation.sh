# End the command processes of the previous generation in a guest kept across an
# adapter restart. Runs as the sandbox user over guest SSH:
#   sh -c "$script" end-generation <list|end> <proc> <uid> <rounds> [session...]
# Targets every process of <uid> in the PID namespace of the guest itself, except this
# shell, its ancestors (the SSH session it runs in) and its own children, and
# except any listed session (that of a guest-resident holder). Processes in a nested
# PID namespace are container workloads and are never touched. Zombies are
# skipped. `end` kills the targets, re-scans until none remain and fails when
# any survive <rounds> one-second rounds. The scan forks nothing.
# Exit status: 0 done, 2 bad arguments, 3 the namespace of a process is unknown,
# 4 targets survived.
mode=$1 proc=$2 uid=$3 rounds=$4
shift 4 || exit 2
spare=" $* "
case $mode in list|end) ;; *) exit 2 ;; esac
for number in "$uid" "$rounds"; do
  case $number in *[!0-9]*|"") exit 2 ;; esac
done
keep=" $$ "
pid=$$
while [ -n "$pid" ] && [ "$pid" != 0 ]; do
  parent=
  while read -r key value rest; do
    [ "$key" = PPid: ] && parent=$value
  done 2>/dev/null < "$proc/$pid/status"
  keep="$keep$parent "
  pid=$parent
done
scan() {
  found=
  for dir in "$proc"/[0-9]*; do
    pid=${dir##*/}
    case $keep in *" $pid "*) continue ;; esac
    owner= state= parent= ns= nested=
    while read -r key value more rest; do
      case $key in
        Uid:) owner=$value ;;
        State:) state=$value ;;
        PPid:) parent=$value ;;
        NSpid:) ns=$value nested=$more ;;
      esac
    done 2>/dev/null < "$dir/status"
    [ "$owner" = "$uid" ] || continue
    [ "$state" = Z ] && continue
    [ "$parent" = $$ ] && continue
    if [ -z "$ns" ]; then
      echo "end-generation: no PID namespace for process $pid" >&2
      exit 3
    fi
    [ -n "$nested" ] && continue
    line=
    read -r line 2>/dev/null < "$dir/stat" || [ -n "$line" ] || continue
    set -- ${line##*") "}
    case $spare in *" $4 "*) continue ;; esac
    found="$found $pid"
  done
}
scan
if [ "$mode" = list ]; then
  echo $found
  exit 0
fi
ended=$found
round=0
while [ -n "$found" ]; do
  if [ "$round" -ge "$rounds" ]; then
    echo "end-generation: processes survived:$found" >&2
    exit 4
  fi
  kill -KILL $found 2>/dev/null
  round=$((round + 1))
  sleep 1
  scan
done
echo "ended:$ended"
