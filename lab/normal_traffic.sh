#!/bin/bash
# Ordinary NetShop use for the normal-traffic baseline (Phase 4).
# Usage: ./normal_traffic.sh [minutes]   (default 45)
URL=http://192.168.56.10:8080
END=$(( $(date +%s) + ${1:-45} * 60 ))
WORDS=(router camera laptop phone cable headset monitor)
COUNT=0
echo "Sending normal traffic for ${1:-45} minutes. Started $(date -u +%Y-%m-%dT%H:%M:%SZ)"
while [ "$(date +%s)" -lt "$END" ]; do
  case $(( RANDOM % 6 )) in
    0) curl -s "$URL/" ;;
    1) curl -s "$URL/search?q=${WORDS[RANDOM % ${#WORDS[@]}]}" ;;
    2) curl -s -c /tmp/jar -d "username=admin&password=password123" "$URL/login" ;;
    3) curl -s "$URL/comments" ;;
    4) curl -s -d "author=shopper&body=Great product $RANDOM" "$URL/comments" ;;
    5) curl -s "$URL/health" ;;
  esac > /dev/null
  COUNT=$(( COUNT + 1 ))
  sleep $(( 2 + RANDOM % 9 ))   # wait 2-10 seconds, like a person
done
echo "Done: $COUNT requests. Finished $(date -u +%Y-%m-%dT%H:%M:%SZ)"
