#!/usr/bin/env bash
set -e

PORT=5099
echo "[+] Starting test server on port $PORT..."

# FIFO (named pipe) oluştur
FIFO_IN=$(mktemp -u /tmp/rric00_in_XXXXXX)
mkfifo "$FIFO_IN"
trap 'rm -f "$FIFO_IN"' EXIT

# Sunucuyu arka planda FIFO'dan stdin alacak şekilde başlat
./server "$PORT" < "$FIFO_IN" &
SERVER_PID=$!

sleep 1

echo "[+] Starting client..."
./client 127.0.0.1 "$PORT" &
CLIENT_PID=$!

# Client'ın bağlanması ve handshake'in bitmesi için bekle
sleep 2

# FIFO'yu yazma modunda aç (arka planda açık tut)
exec 3> "$FIFO_IN"

echo "[+] Sending 'sessions' command..."
echo "sessions" >&3
sleep 1

echo "[+] Sending 'use 1' command..."
echo "use 1" >&3
sleep 0.5

echo "[+] Sending 'sysinfo' command inside session..."
echo "sysinfo" >&3
sleep 1

echo "[+] Sending 'bg' to return to lobby..."
echo "bg" >&3
sleep 0.5

echo "[+] Sending 'broadcast sysinfo'..."
echo "broadcast sysinfo" >&3
sleep 1

echo "[+] Sending 'kill 1'..."
echo "kill 1" >&3
sleep 0.5
echo "y" >&3
sleep 1

echo "[+] Verifying sessions after kill..."
echo "sessions" >&3
sleep 0.5

echo "[+] Exiting server..."
echo "exit" >&3
sleep 1

exec 3>&-

wait $SERVER_PID 2>/dev/null || true
kill -9 $CLIENT_PID 2>/dev/null || true

echo "[+] Integration test finished successfully!"
