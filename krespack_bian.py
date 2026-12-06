"""KresPack - Aplikasi Kompresi Berkas (RLE, Huffman, LZ77)
Tema gelap, GUI Tkinter berbasis tab. Hanya memakai pustaka standar Python.
"""
import os
import time
import heapq
import queue
import struct
import binascii
import threading
from collections import Counter

# ======================================================================
#  BAGIAN 1: ALGORITMA KOMPRESI
# ======================================================================

MAGIC = b"KRSA"
HEAD = ">4sBBQIH"              # magic, algoritma, jenis, ukuran asli, crc32, panjang nama
HSIZE = struct.calcsize(HEAD)
ALGO_ID = {"RLE": 1, "Huffman": 2, "LZ77": 3}
ID_ALGO = {v: k for k, v in ALGO_ID.items()}
EXT = {"RLE": ".rle", "Huffman": ".huff", "LZ77": ".kres"}


# ---------- RLE: pasangan (jumlah, byte) ----------
def rle_encode(data):
    out = bytearray()
    i, n = 0, len(data)
    while i < n:
        b = data[i]
        j = i + 1
        while j < n and data[j] == b and j - i < 255:
            j += 1
        out.append(j - i)
        out.append(b)
        i = j
    return bytes(out)


def rle_decode(data, size=0):
    out = bytearray()
    for k in range(0, len(data) - 1, 2):
        out.extend(bytes([data[k + 1]]) * data[k])
    return bytes(out)


# ---------- Huffman: tabel frekuensi disimpan di header ----------
def build_codes(freq):
    heap = [(f, i, s) for i, (s, f) in enumerate(sorted(freq.items()))]
    heapq.heapify(heap)
    uid = len(heap)
    while len(heap) > 1:
        f1, _, a = heapq.heappop(heap)
        f2, _, b = heapq.heappop(heap)
        heapq.heappush(heap, (f1 + f2, uid, (a, b)))
        uid += 1
    codes = {}
    stack = [(heap[0][2], "")]
    while stack:
        node, pre = stack.pop()
        if isinstance(node, tuple):
            stack.append((node[0], pre + "0"))
            stack.append((node[1], pre + "1"))
        else:
            codes[node] = pre or "0"
    return codes


def huff_encode(data):
    if not data:
        return b""
    freq = Counter(data)
    codes = build_codes(freq)
    head = bytearray(struct.pack(">H", len(freq)))
    for s, f in sorted(freq.items()):
        head += struct.pack(">BI", s, f)
    table = [codes.get(i, "") for i in range(256)]
    bits = "".join(map(table.__getitem__, data))
    pad = (-len(bits)) % 8
    bits += "0" * pad
    body = int(bits, 2).to_bytes(len(bits) // 8, "big")
    return bytes(head) + body


def huff_decode(blob, size):
    if size == 0:
        return b""
    (cnt,) = struct.unpack_from(">H", blob, 0)
    off = 2
    freq = {}
    for _ in range(cnt):
        s, f = struct.unpack_from(">BI", blob, off)
        off += 5
        freq[s] = f
    rev = {c: s for s, c in build_codes(freq).items()}
    body = blob[off:]
    bits = bin(int.from_bytes(body, "big"))[2:].zfill(len(body) * 8)
    out = bytearray()
    cur = ""
    for ch in bits:
        cur += ch
        s = rev.get(cur)
        if s is not None:
            out.append(s)
            cur = ""
            if len(out) == size:
                break
    return bytes(out)


# ---------- LZ77: jendela 4095 byte, panjang cocok 3..18 ----------
def lz_encode(data):
    W, MAXL, MINL = 4095, 18, 3
    n = len(data)
    out = bytearray()
    table = {}
    i, bit, flag_pos = 0, 0, 0
    while i < n:
        if bit == 0:
            flag_pos = len(out)
            out.append(0)
        best_len, best_off = 0, 0
        if i + MINL <= n:
            cand = table.get(data[i:i + 3])
            if cand:
                for p in reversed(cand[-32:]):
                    if i - p > W:
                        break
                    l = 0
                    while l < MAXL and i + l < n and data[p + l] == data[i + l]:
                        l += 1
                    if l > best_len:
                        best_len, best_off = l, i - p
                        if l == MAXL:
                            break
        if best_len >= MINL:
            code = (best_off << 4) | (best_len - MINL)
            out.append(code >> 8)
            out.append(code & 255)
            step = best_len
        else:
            out[flag_pos] |= 1 << bit
            out.append(data[i])
            step = 1
        for k in range(i, min(i + step, n - 2)):
            lst = table.setdefault(data[k:k + 3], [])
            lst.append(k)
            if len(lst) > 64:
                del lst[:-32]
        i += step
        bit = (bit + 1) & 7
    return bytes(out)


def lz_decode(data, size):
    out = bytearray()
    i, n = 0, len(data)
    while i < n and len(out) < size:
        flags = data[i]
        i += 1
        for bit in range(8):
            if i >= n or len(out) >= size:
                break
            if (flags >> bit) & 1:
                out.append(data[i])
                i += 1
            else:
                code = (data[i] << 8) | data[i + 1]
                i += 2
                off, ln = code >> 4, (code & 15) + 3
                st = len(out) - off
                for k in range(ln):
                    out.append(out[st + k])
    return bytes(out)


ENC = {"RLE": rle_encode, "Huffman": huff_encode, "LZ77": lz_encode}
DEC = {"RLE": rle_decode, "Huffman": huff_decode, "LZ77": lz_decode}


# ======================================================================
#  BAGIAN 2: PENGEMASAN FOLDER & BERKAS KONTENER
# ======================================================================

def pack_folder(path):
    """Gabungkan seluruh isi folder menjadi satu blok: [panjang path][panjang data][path][data]..."""
    buf = bytearray()
    for root, dirs, files in os.walk(path):
        dirs.sort()
        for f in sorted(files):
            full = os.path.join(root, f)
            rel = os.path.relpath(full, path).replace(os.sep, "/").encode("utf-8")
            with open(full, "rb") as fh:
                d = fh.read()
            buf += struct.pack(">HQ", len(rel), len(d)) + rel + d
    return bytes(buf)


def unpack_folder(blob, dest):
    os.makedirs(dest, exist_ok=True)
    base = os.path.abspath(dest)
    i = count = 0
    while i < len(blob):
        pl, dl = struct.unpack_from(">HQ", blob, i)
        i += 10
        rel = blob[i:i + pl].decode("utf-8")
        i += pl
        target = os.path.abspath(os.path.join(dest, *rel.split("/")))
        if not target.startswith(base + os.sep):
            raise ValueError("Path di dalam arsip tidak aman")
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as fh:
            fh.write(blob[i:i + dl])
        i += dl
        count += 1
    return count


def unique_path(p):
    if not os.path.exists(p):
        return p
    root, ext = os.path.splitext(p)
    k = 1
    while os.path.exists(f"{root}_hasil{k}{ext}"):
        k += 1
    return f"{root}_hasil{k}{ext}"


def _crc(b):
    return binascii.crc32(b) & 0xFFFFFFFF


def compress_path(src, algo, outdir):
    t0 = time.perf_counter()
    src = os.path.normpath(src)
    kind = 1 if os.path.isdir(src) else 0
    if kind:
        raw = pack_folder(src)
    else:
        with open(src, "rb") as fh:
            raw = fh.read()
    payload = ENC[algo](raw)
    name = os.path.basename(src)
    nb = name.encode("utf-8")
    head = struct.pack(HEAD, MAGIC, ALGO_ID[algo], kind, len(raw), _crc(raw), len(nb))
    out = os.path.join(outdir, name + EXT[algo])
    with open(out, "wb") as fh:
        fh.write(head + nb + payload)
    return {"algo": algo, "output": out, "asli": len(raw),
            "hasil": os.path.getsize(out), "waktu": time.perf_counter() - t0}


def decompress_path(src, outdir):
    t0 = time.perf_counter()
    with open(src, "rb") as fh:
        blob = fh.read()
    if len(blob) < HSIZE or blob[:4] != MAGIC:
        raise ValueError("Bukan berkas KresPack yang valid")
    _, aid, kind, size, crc, nl = struct.unpack_from(HEAD, blob, 0)
    name = blob[HSIZE:HSIZE + nl].decode("utf-8")
    algo = ID_ALGO[aid]
    raw = DEC[algo](blob[HSIZE + nl:], size)
    if len(raw) != size or _crc(raw) != crc:
        raise ValueError("Data rusak: CRC32 tidak cocok")
    out = unique_path(os.path.join(outdir, name))
    if kind == 0:
        with open(out, "wb") as fh:
            fh.write(raw)
    else:
        unpack_folder(raw, out)
    return {"algo": algo, "output": out, "asli": size,
            "hasil": len(blob), "waktu": time.perf_counter() - t0}


def benchmark(src):
    """Jalankan ketiga algoritma pada satu berkas/folder tanpa menyimpan hasil."""
    src = os.path.normpath(src)
    if os.path.isdir(src):
        raw = pack_folder(src)
    else:
        with open(src, "rb") as fh:
            raw = fh.read()
    overhead = HSIZE + len(os.path.basename(src).encode("utf-8"))
    rows = []
    for algo in ENC:
        t0 = time.perf_counter()
        size = len(ENC[algo](raw)) + overhead
        rows.append({"algo": algo, "asli": len(raw), "hasil": size,
                     "waktu": time.perf_counter() - t0})
    return rows


def fmt_size(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.2f} {u}"
        n /= 1024


def ratio(asli, hasil):
    return (hasil / asli * 100) if asli else 0.0


# ======================================================================
#  BAGIAN 3: ANTARMUKA (CUSTOMTKINTER, TEMA MERAH TUA + EMAS ALA KUIL)
#  Membutuhkan:  pip install customtkinter
# ======================================================================

def run_gui():
    import customtkinter as ctk
    from tkinter import filedialog, messagebox

    BG, CARD, CARD2, LINE = "#220a0f", "#33101a", "#451923", "#7a5a2a"
    TXT, MUT = "#fbeed3", "#c9a98a"
    ACC, ACC_H, RED, RED_H, OK, BAD = "#f5c453", "#dba62a", "#c0262d", "#a11d24", "#9be3a0", "#ff8a80"

    ctk.set_appearance_mode("dark")

    def font(size, weight="normal"):
        return ctk.CTkFont(family="Segoe UI", size=size, weight=weight)

    class App(ctk.CTk):
        def __init__(self):
            super().__init__(fg_color=BG)
            self.title("KresPack - Data Compression Tools")
            self.geometry("900x720")
            self.minsize(840, 680)
            self.q = queue.Queue()
            self.busy = False
            self.cb = None
            self._header()
            self._tabs()
            self._footer()
            self.say("siap. pilih berkas atau folder, lalu mulai.")
            self.after(100, self._poll)

        # ---------- potongan UI ----------
        def _header(self):
            h = ctk.CTkFrame(self, fg_color="transparent")
            h.pack(fill="x", padx=28, pady=(22, 8))
            ctk.CTkLabel(h, text="KresPack", font=font(30, "bold"), text_color=TXT).pack(side="left")
            ctk.CTkLabel(h, text="DATA COMPRESSION TOOLS", font=font(11, "bold"), text_color=ACC,
                         fg_color=CARD2, corner_radius=20, padx=14, pady=4).pack(side="left", padx=14, pady=(8, 0))
            ctk.CTkLabel(h, text="RLE  |  Huffman  |  LZ77", font=font(12), text_color=MUT).pack(side="right", pady=(10, 0))

        def _tabs(self):
            self.tabs = ctk.CTkTabview(
                self, fg_color=CARD, corner_radius=20, border_width=2, border_color=LINE, segmented_button_fg_color=CARD2,
                segmented_button_selected_color=RED, segmented_button_selected_hover_color=RED_H,
                segmented_button_unselected_color=CARD2, segmented_button_unselected_hover_color=LINE,
                segmented_button_font=font(13, "bold"))
            self.tabs.pack(fill="both", expand=True, padx=28, pady=8)
            for t in ("Kompres", "Dekompres", "Bandingkan"):
                self.tabs.add(t)
            self._tab_kompres(self.tabs.tab("Kompres"))
            self._tab_dekompres(self.tabs.tab("Dekompres"))
            self._tab_bandingkan(self.tabs.tab("Bandingkan"))

        def _footer(self):
            self.bar = ctk.CTkProgressBar(self, mode="indeterminate", height=6, progress_color=ACC, fg_color=CARD2)
            self.bar.pack(fill="x", padx=28, pady=(8, 6))
            self.bar.set(0)
            self.log = ctk.CTkTextbox(self, height=96, fg_color=CARD, text_color=OK, corner_radius=14,
                                      font=ctk.CTkFont(family="Consolas", size=12))
            self.log.pack(fill="x", padx=28, pady=(0, 22))
            self.log.configure(state="disabled")

        def label(self, parent, text):
            ctk.CTkLabel(parent, text=text, font=font(12), text_color=MUT, anchor="w").pack(fill="x", pady=(12, 3))

        def row(self, parent, text, var, buttons):
            self.label(parent, text)
            f = ctk.CTkFrame(parent, fg_color="transparent")
            f.pack(fill="x")
            ctk.CTkEntry(f, textvariable=var, height=40, corner_radius=12, fg_color=CARD2, border_color=LINE,
                         text_color=TXT, font=font(13)).pack(side="left", fill="x", expand=True)
            for t, c in buttons:
                ctk.CTkButton(f, text=t, command=c, width=92, height=40, corner_radius=12, fg_color=CARD2,
                              hover_color=LINE, text_color=TXT, border_width=1, border_color=LINE,
                              font=font(13)).pack(side="left", padx=(8, 0))

        def go(self, parent, text, cmd):
            ctk.CTkButton(parent, text=text, command=cmd, height=46, corner_radius=14, fg_color=ACC,
                          hover_color=ACC_H, text_color="#3a0d14", font=font(14, "bold")).pack(anchor="w", pady=(20, 6))

        def tile(self, parent, title, col):
            t = ctk.CTkFrame(parent, fg_color=CARD2, corner_radius=14, border_width=1, border_color=LINE)
            t.grid(row=0, column=col, padx=6, pady=6, sticky="nsew")
            parent.grid_columnconfigure(col, weight=1)
            ctk.CTkLabel(t, text=title, font=font(11), text_color=MUT, anchor="w").pack(fill="x", padx=16, pady=(12, 0))
            v = ctk.CTkLabel(t, text="-", font=font(22, "bold"), text_color=TXT, anchor="w")
            v.pack(fill="x", padx=16, pady=(0, 12))
            return v

        def pick_file(self, var, types=None):
            p = filedialog.askopenfilename(filetypes=types or [("Semua berkas", "*.*")])
            if p:
                var.set(p)

        def pick_dir(self, var):
            p = filedialog.askdirectory()
            if p:
                var.set(p)

        # ---------- tab ----------
        def _tab_kompres(self, tab):
            self.k_src, self.k_out = ctk.StringVar(), ctk.StringVar()
            self.k_algo = ctk.StringVar(value="Huffman")
            self.row(tab, "Sumber (berkas atau folder)", self.k_src,
                     [("Berkas", lambda: self.pick_file(self.k_src)), ("Folder", lambda: self.pick_dir(self.k_src))])
            self.label(tab, "Algoritma")
            ctk.CTkSegmentedButton(tab, values=list(ENC), variable=self.k_algo, height=38, corner_radius=12,
                                   fg_color=CARD2, selected_color=RED, selected_hover_color=RED_H,
                                   unselected_color=CARD2, unselected_hover_color=LINE, text_color=TXT,
                                   font=font(13, "bold")).pack(anchor="w")
            self.row(tab, "Folder tujuan (kosong = folder sumber)", self.k_out, [("Pilih", lambda: self.pick_dir(self.k_out))])
            self.go(tab, "Kompres sekarang", self.do_compress)
            g = ctk.CTkFrame(tab, fg_color="transparent")
            g.pack(fill="x", pady=(6, 0))
            self.stat = {k: self.tile(g, k, i) for i, k in enumerate(("Ukuran asli", "Ukuran hasil", "Rasio", "Waktu"))}

        def _tab_dekompres(self, tab):
            self.d_src, self.d_out = ctk.StringVar(), ctk.StringVar()
            self.row(tab, "Berkas terkompresi (.rle / .huff / .kres)", self.d_src,
                     [("Pilih", lambda: self.pick_file(self.d_src, [("KresPack", "*.rle *.huff *.kres"), ("Semua", "*.*")]))])
            self.row(tab, "Folder tujuan (kosong = folder berkas)", self.d_out, [("Pilih", lambda: self.pick_dir(self.d_out))])
            self.go(tab, "Dekompres sekarang", self.do_decompress)
            g = ctk.CTkFrame(tab, fg_color="transparent")
            g.pack(fill="x", pady=(6, 0))
            self.d_stat = {k: self.tile(g, k, i) for i, k in enumerate(("Status", "Algoritma", "Waktu"))}
            self.d_path = ctk.CTkLabel(tab, text="", font=font(12), text_color=MUT, anchor="w", wraplength=760, justify="left")
            self.d_path.pack(fill="x", pady=(8, 0))

        def _tab_bandingkan(self, tab):
            self.b_src = ctk.StringVar()
            self.row(tab, "Sumber (berkas atau folder)", self.b_src,
                     [("Berkas", lambda: self.pick_file(self.b_src)), ("Folder", lambda: self.pick_dir(self.b_src))])
            self.go(tab, "Adu semua algoritma", self.do_compare)
            g = ctk.CTkFrame(tab, fg_color="transparent")
            g.pack(fill="x")
            self.cards = {}
            for i, a in enumerate(ENC):
                c = ctk.CTkFrame(g, fg_color=CARD2, corner_radius=16, border_width=2, border_color=LINE)
                c.grid(row=0, column=i, padx=6, sticky="nsew")
                g.grid_columnconfigure(i, weight=1)
                ctk.CTkLabel(c, text=a, font=font(15, "bold"), text_color=TXT).pack(anchor="w", padx=16, pady=(14, 0))
                pct = ctk.CTkLabel(c, text="-", font=font(30, "bold"), text_color=ACC)
                pct.pack(anchor="w", padx=16)
                pb = ctk.CTkProgressBar(c, height=8, progress_color=ACC, fg_color=LINE)
                pb.set(0)
                pb.pack(fill="x", padx=16, pady=(4, 8))
                info = ctk.CTkLabel(c, text="belum dijalankan", font=font(12), text_color=MUT, justify="left", anchor="w")
                info.pack(fill="x", padx=16, pady=(0, 14))
                self.cards[a] = (c, pct, pb, info)

        # ---------- utilitas ----------
        def say(self, msg):
            self.log.configure(state="normal")
            self.log.insert("end", f"> {msg}\n")
            self.log.see("end")
            self.log.configure(state="disabled")

        def run_bg(self, fn, cb, *args):
            if self.busy:
                return
            self.busy, self.cb = True, cb
            self.bar.start()

            def work():
                try:
                    self.q.put(("ok", fn(*args)))
                except Exception as e:
                    self.q.put(("err", str(e)))
            threading.Thread(target=work, daemon=True).start()

        def _poll(self):
            try:
                tag, val = self.q.get_nowait()
                self.bar.stop()
                self.bar.set(0)
                self.busy = False
                if tag == "ok":
                    self.cb(val)
                else:
                    self.say(f"gagal: {val}")
                    messagebox.showerror("Terjadi kesalahan", val)
            except queue.Empty:
                pass
            self.after(100, self._poll)

        def need(self, var, what):
            p = var.get().strip()
            if not p or not os.path.exists(p):
                messagebox.showwarning("Input belum valid", f"{what} belum dipilih atau tidak ditemukan.")
                return None
            return p

        # ---------- aksi ----------
        def do_compress(self):
            src = self.need(self.k_src, "Sumber")
            if not src:
                return
            out = self.k_out.get().strip() or os.path.dirname(os.path.abspath(src))
            os.makedirs(out, exist_ok=True)
            self.say(f"mengompres {os.path.basename(src)} dengan {self.k_algo.get()}...")
            self.run_bg(compress_path, self.after_compress, src, self.k_algo.get(), out)

        def after_compress(self, r):
            rt = ratio(r["asli"], r["hasil"])
            self.stat["Ukuran asli"].configure(text=fmt_size(r["asli"]))
            self.stat["Ukuran hasil"].configure(text=fmt_size(r["hasil"]))
            self.stat["Rasio"].configure(text=f"{rt:.1f}%", text_color=OK if rt < 100 else BAD)
            self.stat["Waktu"].configure(text=f"{r['waktu']:.2f} s")
            self.say(f"selesai -> {r['output']}")

        def do_decompress(self):
            src = self.need(self.d_src, "Berkas terkompresi")
            if not src:
                return
            out = self.d_out.get().strip() or os.path.dirname(os.path.abspath(src))
            os.makedirs(out, exist_ok=True)
            self.say(f"mendekompres {os.path.basename(src)}...")
            self.run_bg(decompress_path, self.after_decompress, src, out)

        def after_decompress(self, r):
            self.d_stat["Status"].configure(text="CRC32 cocok", text_color=OK)
            self.d_stat["Algoritma"].configure(text=r["algo"])
            self.d_stat["Waktu"].configure(text=f"{r['waktu']:.2f} s")
            self.d_path.configure(text=f"Disimpan di: {r['output']}")
            self.say(f"selesai, data identik -> {r['output']}")

        def do_compare(self):
            src = self.need(self.b_src, "Sumber")
            if not src:
                return
            self.say("membandingkan RLE, Huffman, LZ77...")
            self.run_bg(benchmark, self.after_compare, src)

        def after_compare(self, rows):
            best = min(rows, key=lambda r: r["hasil"])["algo"]
            for r in rows:
                c, pct, pb, info = self.cards[r["algo"]]
                rt = ratio(r["asli"], r["hasil"])
                col = OK if rt < 100 else BAD
                pct.configure(text=f"{rt:.1f}%", text_color=col)
                pb.configure(progress_color=col)
                pb.set(min(rt / 100, 1))
                info.configure(text=f"{fmt_size(r['asli'])}  ->  {fmt_size(r['hasil'])}\nwaktu {r['waktu']:.2f} s")
                c.configure(border_color=ACC if r["algo"] == best else LINE)
            self.say(f"perbandingan selesai. paling kecil: {best}")

    App().mainloop()


if __name__ == "__main__":
    run_gui()