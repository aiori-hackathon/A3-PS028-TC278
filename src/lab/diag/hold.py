"""UDP echo with a hold time, for wifi_real_diag.sh (lab namespaces only; standard library only).

  hold.py server ADDR PORT                     wait the hold time named in the datagram, then echo it
  hold.py client ADDR PORT N GAP_S HOLD_MS     N datagrams of 56 bytes, one every GAP_S; print RTT figures

The RTT includes the hold and this process's own timer and scheduling cost: compare hold 20 with hold 0.
"""
import socket, sys, time
role, addr, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
if role == "server":
    s.bind((addr, port))
    while True:
        d, peer = s.recvfrom(128)
        h = float(d.split()[1]) / 1000
        if h: time.sleep(h)
        s.sendto(d, peer)
else:
    n, gap, hold = int(sys.argv[4]), float(sys.argv[5]), sys.argv[6]
    s.settimeout(1); r = []
    for i in range(n):
        t = time.perf_counter()
        s.sendto(f"{i} {hold}".encode().ljust(56), (addr, port))
        try:
            while int(s.recv(128).split()[0]) != i: pass
            r.append((time.perf_counter() - t) * 1000)
        except TimeoutError: pass
        time.sleep(max(0, gap - (time.perf_counter() - t)))
    r.sort(); q = lambda p: r[min(len(r) - 1, int(p * len(r)))]
    print(f"UDP hold_ms={hold} gap_s={gap} sent={n} received={len(r)} min={r[0]:.2f} p25={q(.25):.2f} median={q(.5):.2f} p75={q(.75):.2f} p95={q(.95):.2f} max={r[-1]:.2f}")
