"""Android JKS 工具的 Tk 桌面入口。"""
import argparse
import io
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout, redirect_stderr
from functools import partial
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

import android_jks_tool as core


FILTERS = {
    'jks': ('Java 密钥库', '*.jks *.keystore'),
    'apk': ('Android 安装包', '*.apk'),
    'pk8': ('PKCS#8 私钥', '*.pk8'),
    'cert': ('X.509 证书', '*.pem *.cer *.crt *.der'),
    'tool': ('可执行文件', '*.exe *.bat *.cmd'),
}


def browse(var, title, kind):
    opts = dict(title=title)
    path = Path(var.get().strip()).expanduser()
    if path.parent.is_dir():
        opts['initialdir'] = str(path.parent.absolute())
    if kind == 'dir':
        if path.is_dir():
            opts['initialdir'] = str(path.absolute())
        result = filedialog.askdirectory(**opts)
    else:
        ext = kind.removeprefix('save:')
        opts['filetypes'] = [FILTERS[ext], ('所有文件', '*.*')]
        if kind.startswith('save:'):
            result = filedialog.asksaveasfilename(**opts, initialfile=path.name,
                                                  defaultextension='.' + ext, confirmoverwrite=False)
        else:
            result = filedialog.askopenfilename(**opts)
    if result:
        var.set(str(Path(result)))


def capture(job):
    output = io.StringIO()
    with redirect_stdout(output), redirect_stderr(output):
        try:
            job()
        except Exception as exc:
            return '执行失败', output.getvalue() + str(exc)
    return '执行完成', output.getvalue()


class Form(ttk.LabelFrame):
    def __init__(self, parent, title):
        super().__init__(parent, text=title, padding=(12, 7))
        self.pack(fill='x', pady=4)
        self.columnconfigure(1, weight=1)

    def field(self, label, default='', *, kind=None, secret=False, choices=None):
        row = self.grid_size()[1]
        var = tk.StringVar(value=default)
        ttk.Label(self, text=label, width=14).grid(row=row, column=0, sticky='w', pady=5)
        if choices:
            widget = ttk.Combobox(self, textvariable=var, values=choices, state='readonly')
        else:
            widget = ttk.Entry(self, textvariable=var, show='●' if secret else '')
        widget.grid(row=row, column=1, sticky='ew', pady=4)
        if kind:
            ttk.Button(self, text='浏览…', width=9, command=partial(browse, var, label, kind)).grid(
                row=row, column=2, padx=(8, 0))
        return var

    def line(self):
        bar = ttk.Frame(self)
        bar.grid(row=self.grid_size()[1], column=0, columnspan=3, sticky='ew', pady=5)
        return bar

    def note(self, text):
        ttk.Label(self.line(), text=text, foreground='#486176').pack(side='left')


class Credentials:
    def __init__(self, form, generate=False):
        self.alias = form.field('密钥别名', core.DEFAULT_ALIAS)
        self.store = form.field('密钥库密码', secret=True)
        self.key = form.field('别名密码', secret=True)
        self.confirm = form.field('确认库密码', secret=True) if generate else None
        form.note('密码至少 6 位；别名密码留空时使用密钥库密码。')

    def read(self):
        store = self.store.get()
        key = self.key.get() or store
        core._validate_password(store, '密钥库密码')
        core._validate_password(key, '别名密码')
        if self.confirm and self.confirm.get() != store:
            raise ValueError('两次输入的密钥库密码不一致')
        return store, key

    def clear(self):
        for var in (self.store, self.key, self.confirm):
            if var is not None:
                var.set('')


def required(var, label):
    value = var.get().strip()
    if not value:
        raise ValueError('请填写' + label)
    return value


def number(var, label, optional=False):
    value = var.get().strip()
    if optional and not value:
        return None
    if not value.isdecimal() or int(value) < 1:
        raise ValueError(label + '必须是正整数')
    return int(value)


def overwrite(outputs, inputs=()):
    if any(p.resolve() == src.resolve() for p in outputs for src in inputs):
        raise ValueError('输出文件不能与输入文件相同')
    existing = [str(p) for p in outputs if p.exists()]
    if existing and not messagebox.askyesno('确认覆盖', '以下文件已存在，覆盖后无法恢复：\n\n' +
                                           '\n'.join(existing) + '\n\n确定覆盖？', default='no'):
        return None
    return bool(existing)


class App:
    def __init__(self, root):
        self.root = root
        root.title('Android JKS 签名工具')
        root.minsize(760, 570)
        root.geometry(f'900x{min(780, root.winfo_screenheight() - 95)}')
        root.protocol('WM_DELETE_WINDOW', self.close)
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.future = None
        ttk.Style().configure('TNotebook.Tab', padding=(15, 6))
        outer = ttk.Frame(root, padding=14)
        outer.pack(fill='both', expand=True)
        self.tabs = ttk.Notebook(outer)
        self.tabs.pack(fill='both', expand=True)
        self.sign_page(self.page('APK 签名'))
        self.generate_page(self.page('生成 JKS'))
        self.convert_page(self.page('转换 JKS'))
        self.settings_page(self.page('工具与密码'))
        bar = ttk.Frame(outer)
        bar.pack(fill='x', pady=(10, 5))
        self.status = tk.StringVar(value='就绪')
        ttk.Label(bar, textvariable=self.status).pack(side='left')
        self.progress = ttk.Progressbar(bar, mode='indeterminate')
        self.progress.pack(side='left', padx=12)
        self.run = ttk.Button(bar, width=18, command=self.submit)
        self.run.pack(side='right')
        ttk.Button(bar, text='清空输入的密码', command=self.clear_passwords).pack(side='right', padx=8)
        self.tabs.bind('<<NotebookTabChanged>>', self.changed)
        self.log = ScrolledText(outer, height=6, wrap='word', state='disabled', relief='flat',
                                background='#eef3f7', foreground='#20364a', padx=10, pady=7)
        self.log.pack(fill='x')
        self.changed()

    def page(self, name):
        panel = ttk.Frame(self.tabs)
        self.tabs.add(panel, text=name)
        canvas = tk.Canvas(panel, highlightthickness=0, bg=ttk.Style().lookup('TFrame', 'background'))
        scroll = ttk.Scrollbar(panel, command=canvas.yview)
        scroll.pack(side='right', fill='y')
        canvas.pack(fill='both', expand=True)
        canvas.configure(yscrollcommand=scroll.set)
        body = ttk.Frame(canvas, padding=(12, 6))
        window = canvas.create_window(0, 0, anchor='nw', window=body)
        body.bind('<Configure>', lambda e: canvas.configure(scrollregion=canvas.bbox('all')))
        canvas.bind('<Configure>', lambda e: canvas.itemconfigure(window, width=e.width))

        def wheel(e):
            if str(e.widget).startswith(str(panel)) and body.winfo_height() > canvas.winfo_height():
                canvas.yview_scroll(-int(e.delta / 120), 'units')
        panel.bind_all('<MouseWheel>', wheel, add='+')
        return body

    def sign_page(self, page):
        files = Form(page, '安装包')
        self.apk = files.field('待签名 APK', kind='apk')
        self.out = files.field('输出 APK', kind='save:apk')
        self.apk.trace_add('write', self.suggest_output)
        options = Form(page, '签名选项')
        bar = options.line()
        self.schemes = {}
        for name in core.SCHEME_CHOICES:
            flag = tk.BooleanVar(value=name != 'v4')
            self.schemes[name] = flag
            ttk.Checkbutton(bar, text=name, variable=flag).pack(side='left', padx=(0, 12))
        self.sdk = []
        for label in ('最低 API', '最高 API'):
            var = tk.StringVar()
            self.sdk.append(var)
            ttk.Label(bar, text=label).pack(side='left', padx=(10, 5))
            ttk.Entry(bar, width=6, textvariable=var).pack(side='left')
        self.keys = ttk.Notebook(page)
        self.keys.pack(fill='x', pady=5)
        jks, pair = ttk.Frame(self.keys), ttk.Frame(self.keys)
        self.keys.add(jks, text='JKS 密钥库')
        self.keys.add(pair, text='PKCS#8 + X.509')
        f = Form(jks, '签名密钥')
        self.jks = f.field('JKS 文件', kind='jks')
        self.sign_pw = Credentials(f)
        self.mode = tk.IntVar()
        bar = f.line()
        for i, text in enumerate(('仅本次输入', '成功后记住密码', '使用已保存密码')):
            ttk.Radiobutton(bar, text=text, variable=self.mode, value=i).pack(side='left', padx=8)
        f = Form(pair, '签名密钥')
        self.pk8 = f.field('私钥文件', kind='pk8')
        self.cert = f.field('证书文件', kind='cert')
        f.note('此方式无需密码，请妥善保管未加密的 .pk8 私钥。')

    def suggest_output(self, *_):
        value = self.apk.get().strip()
        self.out.set(str(core._default_signed_apk(Path(value))) if value and Path(value).name else '')

    def generate_page(self, page):
        f = Form(page, '保存位置')
        self.target = f.field('输出 JKS', 'release.jks', kind='save:jks')
        left, right = ttk.Frame(page), ttk.Frame(page)
        for column in (left, right):
            column.pack(side='left', anchor='n', fill='x', expand=True, padx=3)
        f = Form(left, '证书主体')
        self.subject = {key: f.field(label) for key, label in (
            ('cn', '名称 CN（必填）'), ('org', '组织 O'), ('ou', '部门 OU'),
            ('locality', '城市 L'), ('state', '省 / 州 ST'), ('country', '国家代码 C'))}
        f.note('国家代码为两位字母，例如 CN。')
        self.gen_pw = Credentials(Form(right, '密钥与密码'), generate=True)
        f = Form(right, '证书参数')
        self.bits = f.field('RSA 位数', core.DEFAULT_KEY_SIZE, choices=core.KEY_SIZES)
        self.days = f.field('有效期（天）', core.DEFAULT_VALIDITY_DAYS)

    def convert_page(self, page):
        f = Form(page, '源密钥库')
        self.source = f.field('JKS 文件', kind='jks')
        self.conv_pw = Credentials(f)
        f = Form(page, '导出 PKCS#8 私钥和 X.509 证书')
        self.folder = f.field('输出目录', str(Path.cwd()), kind='dir')
        self.prefix = f.field('文件名前缀')
        f.note('前缀留空时使用小写别名。导出的 .pk8 私钥未加密，请选择安全目录。')

    def settings_page(self, page):
        f = Form(page, '外部工具路径 · 留空自动查找')
        self.tools = {name: f.field(name, kind='tool') for name in ('openssl', 'keytool', 'apksigner')}
        f.note('生成和转换需要 OpenSSL、keytool；APK 签名需要 apksigner。')
        f = Form(page, 'Windows 当前用户保存的签名密码')
        self.cache_file = f.field('JKS 文件', kind='jks')
        self.cache_alias = f.field('密钥别名', core.DEFAULT_ALIAS)
        for all_entries, text in enumerate(('删除指定密码', '删除全部密码')):
            ttk.Button(f.line(), text=text, command=partial(self.forget, bool(all_entries))).pack(side='left')

    def sign(self):
        apk = core._abs_path(required(self.apk, '待签名 APK'))
        out = core._abs_path(self.out.get().strip()) if self.out.get().strip() else core._default_signed_apk(apk)
        jks = self.keys.index('current') == 0
        key = core._abs_path(required(self.jks if jks else self.pk8, '签名密钥路径'))
        cert = None if jks else core._abs_path(required(self.cert, '证书路径'))
        saved = jks and self.mode.get() == 2
        pw = self.sign_pw.read() if jks and not saved else None
        schemes = [s for s, flag in self.schemes.items() if flag.get()]
        if not schemes or ('v4' in schemes and not {'v2', 'v3'}.intersection(schemes)):
            raise ValueError('请选择签名方案；v4 需要同时选择 v2 或 v3')
        args = argparse.Namespace(apk=str(apk), out=str(out), schemes=','.join(schemes),
            key_type='jks' if jks else 'pk8', key_path=str(key), cert_path=str(cert) if cert else None,
            alias=required(self.sign_pw.alias, '别名') if jks else None,
            use_saved_passwords=saved, remember_passwords=jks and self.mode.get() == 1,
            store_pass_env=None, key_pass_env=None, apksigner=self.tools['apksigner'].get().strip(),
            min_sdk_version=number(self.sdk[0], '最低 API', True), max_sdk_version=number(self.sdk[1], '最高 API', True))
        outputs = [out]
        if 'v4' in schemes:
            outputs.append(Path(str(out) + '.idsig'))
        args.force = overwrite(outputs, [apk, key] + ([cert] if cert else []))
        if args.force is not None:
            return partial(core._sign_command, args, passwords=pw)

    def crypto_tools(self):
        return {k: self.tools[k].get().strip() for k in ('openssl', 'keytool')}

    def generate(self):
        target = core._abs_path(required(self.target, '输出 JKS 路径'))
        args = argparse.Namespace(**self.crypto_tools(), output=str(target), alias=required(self.gen_pw.alias, '别名'),
            key_size=int(self.bits.get()), validity_days=number(self.days, '有效期'),
            **{k: v.get().strip() for k, v in self.subject.items()})
        core._build_subject(args)
        pw = self.gen_pw.read()
        args.force = overwrite([target])
        if args.force is not None:
            return partial(core._generate_command, args, passwords=pw)

    def convert(self):
        source = core._abs_path(required(self.source, 'JKS 文件路径'))
        folder = core._abs_path(required(self.folder, '输出目录'))
        alias = core._clean_existing_alias(self.conv_pw.alias.get())
        prefix = core._normalize_prefix(self.prefix.get().strip() or alias.lower())
        pw = self.conv_pw.read()
        force = overwrite([folder / (prefix + ext) for ext in ('.pk8', '.x509.pem')], [source])
        if force is not None:
            args = argparse.Namespace(**self.crypto_tools(), keystore=str(source), out_dir=str(folder),
                                      alias=alias, name=prefix, force=force)
            return partial(core._convert_command, args, passwords=pw)

    def detect(self):
        paths = {k: v.get().strip() for k, v in self.tools.items()}

        def check():
            missing = []
            for name, locate in [('openssl', core._locate_openssl), ('keytool', core._locate_keytool),
                                 ('apksigner', core._locate_apksigner)]:
                try:
                    print(name, ' → ', locate(paths[name]))
                except core.ToolError as exc:
                    missing.append(str(exc))
            if missing:
                raise core.ToolError('\n'.join(missing))
        return check

    def forget(self, all_entries):
        args = argparse.Namespace(all=all_entries, keystore=self.cache_file.get().strip(),
                                  alias=self.cache_alias.get().strip())
        scope = '全部' if all_entries else f'{args.keystore}\n别名：{args.alias}\n'
        if not self.future and messagebox.askyesno('删除密码', f'确认删除{scope}保存的密码？', default='no'):
            self.start(partial(core.cmd_forget_passwords, args))

    def changed(self, *_):
        self.run.configure(text=('签名并验证', '生成 JKS', '转换并导出', '检测工具路径')[self.tabs.index('current')])

    def submit(self):
        try:
            job = (self.sign, self.generate, self.convert, self.detect)[self.tabs.index('current')]()
        except (ValueError, OSError, RuntimeError) as exc:
            messagebox.showerror('请检查输入', str(exc))
            return
        if job:
            self.start(job)

    def start(self, job):
        self.run.state(['disabled'])
        self.status.set('正在执行…')
        self.progress.start()
        self.future = self.pool.submit(capture, job)
        self.root.after(80, self.finish)

    def finish(self):
        if not self.future.done():
            self.root.after(80, self.finish)
            return
        status, text = self.future.result()
        self.future = None
        self.progress.stop()
        self.run.state(['!disabled'])
        self.status.set(status)
        self.log.configure(state='normal')
        self.log.delete('1.0', 'end')
        self.log.insert('end', text)
        self.log.configure(state='disabled')

    def clear_passwords(self):
        for creds in (self.sign_pw, self.gen_pw, self.conv_pw):
            creds.clear()

    def close(self):
        if self.future:
            messagebox.showinfo('任务执行中', '请等当前任务结束后再关闭窗口。')
            return
        self.pool.shutdown()
        self.root.destroy()


if __name__ == '__main__':
    root = tk.Tk()
    App(root)
    root.mainloop()
