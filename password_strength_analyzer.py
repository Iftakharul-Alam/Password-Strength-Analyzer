"""Password Strength Analyzer - local-only Tkinter desktop application."""
from __future__ import annotations

import math
import re
import secrets
import string
import tkinter as tk
from tkinter import ttk, messagebox

COMMON = {
    'password', 'password1', 'password123', '123456', '12345678',
    '123456789', '1234567890', 'qwerty', 'qwerty123', 'admin',
    'admin123', 'letmein', 'welcome', 'welcome123', 'iloveyou',
    'abc123', '111111', '000000', 'monkey', 'dragon', 'sunshine',
    'football', 'passw0rd', 'p@ssw0rd', 'secret', 'changeme'
}
SEQUENCES = ('0123456789', 'abcdefghijklmnopqrstuvwxyz',
             'qwertyuiop', 'asdfghjkl', 'zxcvbnm')
SYMBOLS = '!@#$%^&*()-_=+[]{};:,.?/|~'


def analyze(password: str) -> dict:
    """Heuristic strength score, not a breach check or crack-time guarantee."""
    if not password:
        return dict(score=0, label='No password', color='#64748b',
                    entropy=0.0, feedback=['Enter a password to begin.'])
    length = len(password)
    lower = bool(re.search(r'[a-z]', password))
    upper = bool(re.search(r'[A-Z]', password))
    digits = bool(re.search(r'\d', password))
    symbols = bool(re.search(r'[^A-Za-z0-9]', password))
    classes = sum((lower, upper, digits, symbols))
    pool = (26 if lower else 0) + (26 if upper else 0) + (10 if digits else 0) + (33 if symbols else 0)
    entropy = length * math.log2(max(pool, 1))  # naive upper-bound estimate
    feedback = []
    score = min(length * 4, 48) + max(classes - 1, 0) * 12
    if length < 12:
        feedback.append('Use at least 12 characters; 16 or more is preferable.')
    if classes < 3:
        feedback.append('Consider mixing letter case, numbers, and symbols, or use a long random passphrase.')
    normalized = password.lower()
    common = normalized in COMMON
    if common:
        score = 0
        feedback.append('This is a commonly used password. Do not use it.')
    if any(seq[i:i+4] in normalized or seq[i:i+4][::-1] in normalized
           for seq in SEQUENCES for i in range(len(seq)-3)):
        score -= 25
        feedback.append('Avoid predictable keyboard or alphabetical/number sequences.')
    if re.search(r'(.)\1{2,}', password):
        score -= 15
        feedback.append('Avoid repeating the same character three or more times.')
    if re.search(r'(19|20)\d{2}', password):
        score -= 8
        feedback.append('Avoid recognizable years and dates.')
    if len(set(password)) <= max(2, length // 3):
        score -= 15
        feedback.append('Use more varied characters; this password repeats too much.')
    score = max(0, min(100, score))
    if score < 20:
        label, color = 'Very Weak', '#dc2626'
    elif score < 40:
        label, color = 'Weak', '#ea580c'
    elif score < 65:
        label, color = 'Moderate', '#d97706'
    elif score < 85:
        label, color = 'Strong', '#16a34a'
    else:
        label, color = 'Very Strong', '#15803d'
    if not feedback:
        feedback.append('Good structure. Use a unique password for every account and enable MFA.')
    feedback.append('Scores and entropy are heuristic estimates, not proof of security.')
    return dict(score=score, label=label, color=color, entropy=entropy, feedback=feedback)


def generate_password(length: int = 20, use_symbols: bool = True) -> str:
    if length < 12 or length > 128:
        raise ValueError('Length must be between 12 and 128.')
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if use_symbols:
        groups.append(SYMBOLS)
    alphabet = ''.join(groups)
    # Guarantee at least one character from each chosen group, then shuffle securely.
    chars = [secrets.choice(group) for group in groups]
    chars.extend(secrets.choice(alphabet) for _ in range(length - len(chars)))
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return ''.join(chars)


class PasswordApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title('Password Strength Analyzer')
        self.geometry('700x600')
        self.minsize(580, 510)
        self.configure(bg='#f5f7fb')
        self.password = tk.StringVar()
        self.visible = tk.BooleanVar(value=False)
        self.symbols = tk.BooleanVar(value=True)
        self.length = tk.IntVar(value=20)
        self._build()
        self.password.trace_add('write', lambda *_: self.refresh())
        self.refresh()

    def _build(self):
        style = ttk.Style(self)
        style.theme_use('clam')
        style.configure('TButton', padding=9, font=('Arial', 10))
        style.configure('TCheckbutton', background='#ffffff')
        style.configure('TSpinbox', padding=5)
        outer = tk.Frame(self, bg='#f5f7fb', padx=25, pady=22)
        outer.pack(fill='both', expand=True)
        tk.Label(outer, text='Password Strength Analyzer', font=('Arial', 21, 'bold'),
                 bg='#f5f7fb', fg='#14213d').pack(anchor='w')
        tk.Label(outer, text='Local-only analysis • Passwords are not saved or transmitted',
                 font=('Arial', 10), bg='#f5f7fb', fg='#64748b').pack(anchor='w', pady=(5, 15))
        panel = tk.Frame(outer, bg='white', padx=20, pady=18, highlightbackground='#e2e8f0', highlightthickness=1)
        panel.pack(fill='both', expand=True)
        tk.Label(panel, text='Enter a password', bg='white', fg='#334155',
                 font=('Arial', 11, 'bold')).pack(anchor='w')
        input_row = tk.Frame(panel, bg='white')
        input_row.pack(fill='x', pady=(8, 15))
        self.entry = ttk.Entry(input_row, textvariable=self.password, show='•', font=('Arial', 13))
        self.entry.pack(side='left', fill='x', expand=True)
        ttk.Button(input_row, text='Show / Hide', command=self.toggle_visibility).pack(side='left', padx=(8, 0))
        self.strength = tk.Label(panel, bg='white', fg='#64748b', font=('Arial', 12, 'bold'))
        self.strength.pack(anchor='w')
        self.bar_canvas = tk.Canvas(panel, height=14, bg='#e2e8f0', highlightthickness=0)
        self.bar_canvas.pack(fill='x', pady=(8, 8))
        self.bar_canvas.bind('<Configure>', lambda _: self.draw_bar())
        self.entropy = tk.Label(panel, bg='white', fg='#64748b', font=('Arial', 10))
        self.entropy.pack(anchor='w', pady=(0, 14))
        tk.Label(panel, text='Security feedback', bg='white', fg='#334155',
                 font=('Arial', 11, 'bold')).pack(anchor='w')
        self.feedback = tk.Text(panel, height=7, wrap='word', relief='flat', bg='#f8fafc',
                                fg='#334155', font=('Arial', 10), padx=10, pady=10)
        self.feedback.pack(fill='both', expand=True, pady=(8, 14))
        self.feedback.configure(state='disabled')
        tk.Label(panel, text='Secure password generator', bg='white', fg='#334155',
                 font=('Arial', 11, 'bold')).pack(anchor='w', pady=(0, 8))
        generator = tk.Frame(panel, bg='white')
        generator.pack(fill='x')
        tk.Label(generator, text='Length:', bg='white').pack(side='left')
        ttk.Spinbox(generator, from_=12, to=128, textvariable=self.length, width=5).pack(side='left', padx=(7, 15))
        ttk.Checkbutton(generator, text='Include symbols', variable=self.symbols).pack(side='left')
        ttk.Button(generator, text='Generate', command=self.generate).pack(side='right')
        ttk.Button(panel, text='Clear password', command=lambda: self.password.set('')).pack(anchor='e', pady=(14, 0))
        self.entry.focus_set()

    def toggle_visibility(self):
        self.visible.set(not self.visible.get())
        self.entry.configure(show='' if self.visible.get() else '•')

    def draw_bar(self):
        self.bar_canvas.delete('all')
        result = analyze(self.password.get())
        width = self.bar_canvas.winfo_width()
        self.bar_canvas.create_rectangle(0, 0, width * result['score'] / 100, 14,
                                         fill=result['color'], outline='')

    def refresh(self):
        result = analyze(self.password.get())
        self.strength.configure(text=f"{result['label']}  •  {result['score']}/100", fg=result['color'])
        self.entropy.configure(text=f"Naive character-pool entropy upper bound: {result['entropy']:.1f} bits")
        self.feedback.configure(state='normal')
        self.feedback.delete('1.0', 'end')
        self.feedback.insert('end', '\n'.join('• ' + msg for msg in result['feedback']))
        self.feedback.configure(state='disabled')
        self.draw_bar()

    def generate(self):
        try:
            length = self.length.get()
            self.password.set(generate_password(length, self.symbols.get()))
        except (ValueError, tk.TclError) as exc:
            messagebox.showerror('Invalid length', str(exc))


if __name__ == '__main__':
    PasswordApp().mainloop()
