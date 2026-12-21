#!/usr/bin/env python3
"""A simple window for the PII redactor, built with Tkinter.

Tkinter is part of the Python standard library, so this runs on a
stock install with nothing extra to add:

    python gui.py

All the redaction logic lives in redact.py -- this file is only the
window. Nothing here runs (and no window opens) when the file is
imported, which the tests rely on.
"""

import tkinter as tk
from tkinter import scrolledtext

from redact import redact_detailed, format_summary


def build_window(root: tk.Tk) -> None:
    root.title("PII Redactor")
    root.geometry("640x560")

    tk.Label(root, text="Paste text that might contain personal data:").pack(
        anchor="w", padx=10, pady=(10, 2))
    input_box = scrolledtext.ScrolledText(root, wrap=tk.WORD, height=10)
    input_box.pack(fill=tk.BOTH, expand=True, padx=10)

    controls = tk.Frame(root)
    controls.pack(fill=tk.X, padx=10, pady=8)
    mask_var = tk.BooleanVar(value=False)
    tk.Checkbutton(controls, text="Mask mode (keep last 4 of cards, "
                                  "first letter of emails)",
                   variable=mask_var).pack(side=tk.LEFT)

    status = tk.Label(root, text="", anchor="w", fg="#444444")
    output_box = scrolledtext.ScrolledText(root, wrap=tk.WORD, height=10)
    output_box.configure(state=tk.DISABLED)

    def set_output(text: str) -> None:
        output_box.configure(state=tk.NORMAL)
        output_box.delete("1.0", tk.END)
        output_box.insert(tk.END, text)
        output_box.configure(state=tk.DISABLED)

    def on_redact() -> None:
        text = input_box.get("1.0", tk.END)
        cleaned, counts, lines = redact_detailed(text, mask=mask_var.get())
        set_output(cleaned)
        if counts:
            status.configure(text="Redacted: " + format_summary(counts, lines))
        else:
            status.configure(text="Nothing to redact.")

    def on_copy() -> None:
        root.clipboard_clear()
        root.clipboard_append(output_box.get("1.0", tk.END).rstrip("\n"))
        status.configure(text="Cleaned text copied to the clipboard.")

    tk.Button(controls, text="Redact", command=on_redact).pack(side=tk.RIGHT)
    tk.Label(root, text="Cleaned text:").pack(anchor="w", padx=10, pady=(2, 2))
    output_box.pack(fill=tk.BOTH, expand=True, padx=10)
    tk.Button(root, text="Copy Output", command=on_copy).pack(pady=6)
    status.pack(fill=tk.X, padx=10, pady=(0, 8))


def main() -> None:
    root = tk.Tk()
    build_window(root)
    root.mainloop()


if __name__ == "__main__":
    main()
