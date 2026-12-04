"""Check `ruleglass connect --helper ftp` against the kernel with a real passive-mode FTP transfer.

    sudo python3 tools/kernel_ftp.py

A small FTP server runs on the host and offers one fixed passive port. A client behind it lists a directory with
Python's ftplib. Each ruleset is judged by ruleglass and by whether the transfer worked. Needs conntrack's FTP
helper in the kernel and `-j CT --helper`. Exit status 1 if any disagree.
"""
import os, socket, socketserver, subprocess, sys, threading
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src")); sys.path.insert(0, HERE)

PASSIVE = 50000


def server():
    host = sys.argv[2]

    class Control(socketserver.StreamRequestHandler):
        def handle(self):
            def say(text):
                self.wfile.write((text + "\r\n").encode()); self.wfile.flush()
            say("220 test server")
            data = None
            for raw in self.rfile:
                cmd, _, arg = raw.decode().strip().partition(" ")
                cmd = cmd.upper()
                if cmd == "USER": say("331 password please")
                elif cmd == "PASS": say("230 in")
                elif cmd == "SYST": say("215 UNIX Type: L8")
                elif cmd == "TYPE": say("200 ok")
                elif cmd == "PASV":
                    data = socket.socket(); data.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    data.bind((host, PASSIVE)); data.listen(1)
                    a = host.replace(".", ",")
                    say(f"227 Entering Passive Mode ({a},{PASSIVE // 256},{PASSIVE % 256})")
                elif cmd == "LIST":
                    say("150 here it comes")
                    try:
                        data.settimeout(2)
                        conn, _ = data.accept()
                        conn.sendall(b"-rw-r--r-- 1 u g 5 Jan 1 00:00 file.txt\r\n"); conn.close()
                        say("226 done")
                    except OSError:
                        say("425 no data connection")
                    data.close()
                elif cmd == "QUIT": say("221 bye"); return
                else: say("502 no")

    class S(socketserver.ThreadingTCPServer):
        allow_reuse_address = True; daemon_threads = True
    S((host, 21), Control).serve_forever()


def transfer(host, src):
    import ftplib
    f = ftplib.FTP(source_address=(src, 0), timeout=1.5)
    try:
        f.connect(host, 21); f.login(); lines = []
        f.retrlines("LIST", lines.append); f.quit()
        return bool(lines)
    except (OSError, ftplib.Error):
        return False


CASES = [
    ("helper and RELATED accepted", "-A PREROUTING -p tcp --dport 21 -j CT --helper ftp", "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"),
    ("no helper rule", None, "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"),
    ("helper, RELATED not accepted", "-A PREROUTING -p tcp --dport 21 -j CT --helper ftp", "-m conntrack --ctstate ESTABLISHED -j ACCEPT"),
    ("no helper, passive port opened", None, "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n-A INPUT -p tcp --dport 50000 -j ACCEPT"),
    ("helper for another port", "-A PREROUTING -p tcp --dport 2121 -j CT --helper ftp", "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"),
    ("helper for this client", "-A PREROUTING -s 198.51.100.2 -p tcp --dport 21 -j CT --helper ftp", "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"),
    ("helper for another client", "-A PREROUTING -s 10.9.9.9 -p tcp --dport 21 -j CT --helper ftp", "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"),
    ("RELATED only for another port", "-A PREROUTING -p tcp --dport 21 -j CT --helper ftp", "-m conntrack --ctstate ESTABLISHED -j ACCEPT\n-A INPUT -m conntrack --ctstate RELATED -p tcp --dport 50001 -j ACCEPT"),
    ("RELATED for the passive port", "-A PREROUTING -p tcp --dport 21 -j CT --helper ftp", "-m conntrack --ctstate ESTABLISHED -j ACCEPT\n-A INPUT -m conntrack --ctstate RELATED -p tcp --dport 50000 -j ACCEPT"),
    ("RELATED dropped before it is accepted", "-A PREROUTING -p tcp --dport 21 -j CT --helper ftp", "-m conntrack --ctstate RELATED -j DROP\n-A INPUT -m conntrack --ctstate ESTABLISHED -j ACCEPT"),
    ("helper after a notrack rule", "-A PREROUTING -p tcp --dport 21 -j CT --notrack\n-A PREROUTING -p tcp --dport 21 -j CT --helper ftp", "-m conntrack --ctstate UNTRACKED,ESTABLISHED,RELATED -j ACCEPT"),
]


def main():
    import kernel_lab as L
    from ruleglass.conn import connect
    from ruleglass.parse import parse
    from ruleglass.trace import Packet
    lab = L.Lab(v=4)
    srv = subprocess.Popen(["ip", "netns", "exec", L.H, sys.executable, os.path.abspath(__file__), "--server", L.HOST[4]])
    import time; time.sleep(0.5)
    bad, n = [], 0
    try:
        for name, raw, flt in CASES:
            L.sh("ip", "netns", "exec", L.H, "iptables", "-t", "raw", "-F")
            L.sh("ip", "netns", "exec", L.H, "iptables-restore", input=
                 "*filter\n:INPUT DROP [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 21 -j ACCEPT\n"
                 f"-A INPUT {flt}\nCOMMIT\n*raw\n:PREROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n{raw or ''}\nCOMMIT\n")
            L.sh("ip", "netns", "exec", L.H, "conntrack", "-F", check=False)
            saved = L.sh("ip", "netns", "exec", L.H, "iptables-save").stdout
            code = f"import sys; sys.path.insert(0, {HERE!r}); import kernel_ftp; print(kernel_ftp.transfer({L.HOST[4]!r}, {L.CLIENT[4]!r}))"
            real = L.sh("ip", "netns", "exec", L.C, sys.executable, "-c", code).stdout.strip() == "True"
            got = connect(parse(saved), "INPUT", Packet(proto="tcp", src=L.CLIENT[4], dst=L.HOST[4], sport=40000, dport=21, iif=L.HDEV),
                          full=True, helper="ftp", data_port=PASSIVE)
            ok = got["result"] == "uncertain" or (got["result"] == "works") == real
            n += 1
            print(f"{'ok ' if ok else 'BAD'} {name:<42} kernel={'transfer worked' if real else 'transfer failed':<16} ruleglass={got['result']}")
            if not ok:
                bad.append((name, saved, got))
    finally:
        srv.kill(); lab.close()
    print(f"{n} rulesets, {len(bad)} disagreements")
    for name, saved, got in bad:
        print("----", name); print(saved); print(got["steps"][-1], got["notes"])
    return 1 if bad else 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["--server"]:
        server()
    else:
        sys.exit(main())
