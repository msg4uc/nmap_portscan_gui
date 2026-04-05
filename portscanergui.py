# portscanergui.py
# Network Port Scanner GUI — AICTE Internship Project
# Language: Python 3.7+ | License: MIT
# Scan only hosts you own or have explicit written permission to scan.

import socket
import threading
import time
import queue
import sys
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

# ─── Service map ────────────────────────────────────────────────────────────────
COMMON_PORTS = {
    21:   'FTP',
    22:   'SSH',
    23:   'Telnet',
    25:   'SMTP',
    53:   'DNS',
    80:   'HTTP',
    110:  'POP3',
    143:  'IMAP',
    443:  'HTTPS',
    3306: 'MySQL',
    3389: 'RDP',
    5900: 'VNC',
    8080: 'HTTP-Alt',
}

# ─── Backend: PortScanner ────────────────────────────────────────────────────────
class PortScanner:
    """
    Resolves the target hostname to an IP address, then spawns up to
    MAX_THREADS concurrent daemon threads to probe each TCP port in the range.
    Results are pushed into result_queue as 3-tuples:
        ('open',  port, service_name)
        ('done',  None, None)         – scan finished normally
        ('error', None, message)      – resolution / fatal error
    The stop_event can be set at any time to abort the scan gracefully.
    """
    MAX_THREADS = 500
    TIMEOUT     = 0.5          # seconds per connect attempt

    def __init__(self, target: str, start_port: int, end_port: int,
                 result_queue: queue.Queue, stop_event: threading.Event):
        self.target       = target
        self.start_port   = start_port
        self.end_port     = end_port
        self.result_queue = result_queue
        self.stop_event   = stop_event
        self.resolved_ip  = None

    # ── public ──────────────────────────────────────────────────────────────────
    def resolve(self) -> bool:
        """Resolve hostname → IP. Returns False and enqueues an error on failure."""
        try:
            self.resolved_ip = socket.gethostbyname(self.target)
            return True
        except socket.gaierror as exc:
            self.result_queue.put(('error', None, f'DNS resolution failed: {exc}'))
            return False

    def run(self):
        """Blocking call – meant to run in its own thread."""
        if not self.resolve():
            return

        sem = threading.Semaphore(self.MAX_THREADS)
        threads = []

        for port in range(self.start_port, self.end_port + 1):
            if self.stop_event.is_set():
                break
            sem.acquire()
            t = threading.Thread(
                target=self._worker,
                args=(sem, port),
                daemon=True,
            )
            t.start()
            threads.append(t)

        for t in threads:
            t.join()

        self.result_queue.put(('done', None, None))

    # ── private ─────────────────────────────────────────────────────────────────
    def _worker(self, sem: threading.Semaphore, port: int):
        try:
            if self.stop_event.is_set():
                return
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.TIMEOUT)
            result = s.connect_ex((self.resolved_ip, port))
            s.close()
            if result == 0:
                service = COMMON_PORTS.get(port, 'Unknown')
                self.result_queue.put(('open', port, service))
        finally:
            sem.release()


# ─── Frontend: ScannerGUI ────────────────────────────────────────────────────────
class ScannerGUI(tk.Tk):
    POLL_MS   = 40     # queue-drain interval (ms)
    TIMER_MS  = 200    # elapsed-time update interval (ms)

    def __init__(self):
        super().__init__()
        self.title('Network Port Scanner')
        self.resizable(True, True)
        self.minsize(700, 500)

        # ── state ────────────────────────────────────────────────────────────────
        self._result_queue: queue.Queue        = queue.Queue()
        self._stop_event:   threading.Event    = threading.Event()
        self._scan_thread:  threading.Thread | None = None
        self._start_time:   float | None       = None
        self._timer_job:    str   | None       = None
        self._total_ports   = 0
        self._scanned_ports = 0
        self._open_ports:   list[str]          = []

        self._build_ui()

    # ════════════════════════════════════════════════════════════════════════════
    # UI construction
    # ════════════════════════════════════════════════════════════════════════════
    def _build_ui(self):
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)

        # ── settings frame ───────────────────────────────────────────────────────
        cfg = ttk.LabelFrame(self, text=' Scan Settings ', padding=8)
        cfg.grid(row=0, column=0, padx=10, pady=(10, 4), sticky='ew')
        cfg.columnconfigure((1, 3, 5), weight=1)

        ttk.Label(cfg, text='Target:').grid(row=0, column=0, padx=(0, 4), sticky='w')
        self._target_var = tk.StringVar(value='scanme.nmap.org')
        self._target_entry = ttk.Entry(cfg, textvariable=self._target_var, width=28)
        self._target_entry.grid(row=0, column=1, padx=(0, 16), sticky='ew')

        ttk.Label(cfg, text='Start port:').grid(row=0, column=2, padx=(0, 4), sticky='w')
        self._start_var = tk.StringVar(value='1')
        ttk.Entry(cfg, textvariable=self._start_var, width=8).grid(row=0, column=3, padx=(0, 16), sticky='ew')

        ttk.Label(cfg, text='End port:').grid(row=0, column=4, padx=(0, 4), sticky='w')
        self._end_var = tk.StringVar(value='1024')
        ttk.Entry(cfg, textvariable=self._end_var, width=8).grid(row=0, column=5, padx=(0, 16), sticky='ew')

        self._start_btn = ttk.Button(cfg, text='Start Scan', command=self._start_scan)
        self._start_btn.grid(row=0, column=6, padx=(0, 4))

        self._stop_btn = ttk.Button(cfg, text='Stop', command=self._stop_scan, state='disabled')
        self._stop_btn.grid(row=0, column=7)

        # ── status bar ───────────────────────────────────────────────────────────
        bar = ttk.Frame(self, padding=(10, 2))
        bar.grid(row=1, column=0, sticky='ew')
        bar.columnconfigure(0, weight=1)

        self._status_var = tk.StringVar(value='Idle')
        ttk.Label(bar, textvariable=self._status_var).grid(row=0, column=0, sticky='w')

        self._elapsed_var = tk.StringVar(value='00:00')
        ttk.Label(bar, textvariable=self._elapsed_var).grid(row=0, column=1, sticky='e')

        self._progress = ttk.Progressbar(bar, mode='determinate', length=200)
        self._progress.grid(row=1, column=0, columnspan=2, sticky='ew', pady=(2, 0))

        # ── results pane ─────────────────────────────────────────────────────────
        pane = ttk.Frame(self, padding=(10, 0))
        pane.grid(row=2, column=0, sticky='nsew', padx=0, pady=0)
        self.rowconfigure(2, weight=1)
        pane.columnconfigure(0, weight=1)
        pane.rowconfigure(0, weight=1)

        self._text = tk.Text(pane, wrap='none', font=('Courier', 10),
                             state='disabled', relief='flat', bd=1)
        self._text.grid(row=0, column=0, sticky='nsew')

        vsb = ttk.Scrollbar(pane, orient='vertical',   command=self._text.yview)
        hsb = ttk.Scrollbar(pane, orient='horizontal', command=self._text.xview)
        self._text['yscrollcommand'] = vsb.set
        self._text['xscrollcommand'] = hsb.set
        vsb.grid(row=0, column=1, sticky='ns')
        hsb.grid(row=1, column=0, sticky='ew')

        # colour tags
        self._text.tag_configure('header', foreground='#1a6fb5', font=('Courier', 10, 'bold'))
        self._text.tag_configure('open',   foreground='#228b22', font=('Courier', 10, 'bold'))
        self._text.tag_configure('info',   foreground='#888888')
        self._text.tag_configure('error',  foreground='#cc0000', font=('Courier', 10, 'bold'))

        # ── bottom buttons ───────────────────────────────────────────────────────
        bot = ttk.Frame(self, padding=(10, 6))
        bot.grid(row=3, column=0, sticky='ew')

        self._clear_btn = ttk.Button(bot, text='Clear', command=self._clear)
        self._clear_btn.pack(side='left', padx=(0, 6))

        self._save_btn = ttk.Button(bot, text='Save Results',
                                    command=self._save, state='disabled')
        self._save_btn.pack(side='left')

        # disclaimer
        ttk.Label(
            bot,
            text='Scan only hosts / networks you own or have explicit permission to scan.',
            foreground='#888888',
            font=('TkDefaultFont', 8),
        ).pack(side='right')

    # ════════════════════════════════════════════════════════════════════════════
    # Scan control
    # ════════════════════════════════════════════════════════════════════════════
    def _start_scan(self):
        target = self._target_var.get().strip()
        if not target:
            messagebox.showwarning('Input error', 'Please enter a target host.')
            return
        try:
            start_port = int(self._start_var.get())
            end_port   = int(self._end_var.get())
            assert 0 <= start_port <= 65535
            assert 0 <= end_port   <= 65535
            assert start_port <= end_port
        except (ValueError, AssertionError):
            messagebox.showwarning('Input error',
                                   'Ports must be integers in 0–65535 with Start ≤ End.')
            return

        # reset state
        self._clear()
        self._open_ports   = []
        self._scanned_ports = 0
        self._total_ports  = end_port - start_port + 1
        self._progress['value'] = 0
        self._progress['maximum'] = self._total_ports

        self._stop_event.clear()
        self._result_queue = queue.Queue()

        scanner = PortScanner(target, start_port, end_port,
                              self._result_queue, self._stop_event)

        self._write(f'Target : {target}\n', 'header')
        self._write(f'Range  : {start_port}–{end_port}\n', 'header')
        self._write('─' * 42 + '\n', 'info')

        self._start_time = time.time()
        self._set_scanning(True)
        self._tick_timer()

        self._scan_thread = threading.Thread(target=scanner.run, daemon=True)
        self._scan_thread.start()
        self.after(self.POLL_MS, self._poll)

    def _stop_scan(self):
        self._stop_event.set()
        self._status_var.set('Stopping…')
        self._stop_btn.configure(state='disabled')

    # ════════════════════════════════════════════════════════════════════════════
    # Queue polling
    # ════════════════════════════════════════════════════════════════════════════
    def _poll(self):
        try:
            while True:
                kind, port, payload = self._result_queue.get_nowait()

                if kind == 'open':
                    self._scanned_ports += 1
                    line = f'[+] Port {port:>5}  ({payload})\n'
                    self._write(line, 'open')
                    self._open_ports.append(line.strip())
                    self._progress['value'] = self._scanned_ports
                    self._status_var.set(
                        f'Scanning…  {self._scanned_ports}/{self._total_ports} ports checked'
                    )

                elif kind == 'done':
                    self._finish()
                    return

                elif kind == 'error':
                    self._write(f'ERROR: {payload}\n', 'error')
                    self._finish()
                    return

        except queue.Empty:
            pass

        self.after(self.POLL_MS, self._poll)

    # ════════════════════════════════════════════════════════════════════════════
    # Helpers
    # ════════════════════════════════════════════════════════════════════════════
    def _finish(self):
        self._stop_timer()
        self._set_scanning(False)
        n = len(self._open_ports)
        self._write('─' * 42 + '\n', 'info')
        self._write(f'Scan complete.  {n} open port{"s" if n != 1 else ""} found.\n', 'header')
        self._status_var.set(f'Completed — {n} open port{"s" if n != 1 else ""} found')
        if n:
            self._save_btn.configure(state='normal')

    def _set_scanning(self, active: bool):
        state_on  = 'normal'
        state_off = 'disabled'
        self._start_btn.configure(state=state_off if active else state_on)
        self._stop_btn.configure( state=state_on  if active else state_off)
        self._clear_btn.configure(state=state_off if active else state_on)

    def _write(self, text: str, tag: str = ''):
        self._text.configure(state='normal')
        if tag:
            self._text.insert('end', text, tag)
        else:
            self._text.insert('end', text)
        self._text.see('end')
        self._text.configure(state='disabled')

    def _clear(self):
        self._text.configure(state='normal')
        self._text.delete('1.0', 'end')
        self._text.configure(state='disabled')
        self._progress['value'] = 0
        self._status_var.set('Idle')
        self._elapsed_var.set('00:00')
        self._save_btn.configure(state='disabled')
        self._open_ports = []

    def _save(self):
        path = filedialog.asksaveasfilename(
            defaultextension='.txt',
            filetypes=[('Text file', '*.txt'), ('All files', '*.*')],
            title='Save scan results',
        )
        if not path:
            return
        try:
            with open(path, 'w') as f:
                f.write('\n'.join(self._open_ports) + '\n')
            messagebox.showinfo('Saved', f'Results saved to:\n{path}')
        except OSError as exc:
            messagebox.showerror('Save failed', str(exc))

    # ── timer ────────────────────────────────────────────────────────────────────
    def _tick_timer(self):
        if self._start_time is None:
            return
        elapsed = int(time.time() - self._start_time)
        m, s = divmod(elapsed, 60)
        self._elapsed_var.set(f'{m:02d}:{s:02d}')
        self._timer_job = self.after(self.TIMER_MS, self._tick_timer)

    def _stop_timer(self):
        if self._timer_job:
            self.after_cancel(self._timer_job)
            self._timer_job  = None
        self._start_time = None


# ─── Entry point ─────────────────────────────────────────────────────────────────
def main():
    # Windows: keep the console window from flashing
    if sys.platform == 'win32':
        try:
            import ctypes
            ctypes.windll.kernel32.FreeConsole()
        except Exception:
            pass

    app = ScannerGUI()
    app.mainloop()


if __name__ == '__main__':
    main()
