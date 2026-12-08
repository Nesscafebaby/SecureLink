#§I1
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
import threading, queue, socket, json, ipaddress
import sys
import crypto, red

MAX_CONTENT_BYTES = 50 * 1024 * 1024
APP_DIR = Path(sys.executable if getattr(sys, 'frozen', False) else __file__).resolve().parent
INBOX = APP_DIR / 'recibidos'

#§I2
class App:
    def __init__(self, root):
        self.root = root
        root.title('SecureLink | Comunicación segura')
        root.geometry('1120x740')
        root.minsize(880, 650)
        root.configure(bg='#0b1220')
        self.q = queue.Queue()
        self.key = crypto.keys()
        self.pem = crypto.public(self.key)
        self.file = None
        self.running = False
        self.receiver_stop = threading.Event()
        self.receiver_lock = threading.Lock()
        self.receiver_connection = None
        self.ip = tk.StringVar()
        self.fp = tk.StringVar()
        self.tamper = tk.StringVar(value='Sin alterar')
        self.receiver_status = tk.StringVar(value='Receptor inactivo')
        self.send_status = tk.StringVar(value='Listo para enviar')

#§I3
        style = ttk.Style(root)
        style.theme_use('clam')
        style.configure('TFrame', background='#0b1220')
        style.configure('Panel.TFrame', background='#151f31')
        style.configure('TLabel', background='#151f31', foreground='#e6edf7',
                        font=('Segoe UI', 10))
        style.configure('Brand.TLabel', background='#0b1220', foreground='#f1f6ff',
                        font=('Segoe UI', 28, 'bold'))
        style.configure('Subtitle.TLabel', background='#0b1220', foreground='#98abc5')
        style.configure('Heading.TLabel', font=('Segoe UI', 15, 'bold'))
        style.configure('Muted.TLabel', foreground='#a8bad1')
        style.configure('Status.TLabel', foreground='#78e6d2', font=('Segoe UI', 11, 'bold'))
        style.configure('TButton', background='#22324b', foreground='#e6edf7',
                        borderwidth=0, padding=(12, 7), font=('Segoe UI', 10, 'bold'))
        style.map('TButton', background=[('active', '#304867')])
        style.configure('Accent.TButton', background='#5eead4', foreground='#092522')
        style.map('Accent.TButton', background=[('active', '#99f6e4')])
        for widget_style in ('TEntry', 'TCombobox'):
            style.configure(widget_style, fieldbackground='#0d1728', foreground='#e6edf7',
                            insertcolor='#e6edf7', bordercolor='#324562',
                            lightcolor='#324562', darkcolor='#324562', padding=6)
            style.map(widget_style, fieldbackground=[('readonly', '#0d1728')],
                      foreground=[('readonly', '#e6edf7')],
                      bordercolor=[('focus', '#5eead4')])
        root.option_add('*TCombobox*Listbox.background', '#0d1728')
        root.option_add('*TCombobox*Listbox.foreground', '#e6edf7')

#§I4
        page = ttk.Frame(root, padding=(24, 14))
        page.pack(fill='both', expand=True)
        ttk.Label(page, text='SecureLink', style='Brand.TLabel').pack(anchor='w')
        ttk.Label(page, text='Comunicación segura  /  Camellia + RSA',
                  style='Subtitle.TLabel').pack(anchor='w', pady=(0, 14))

        workspace = ttk.Frame(page)
        workspace.pack(fill='x')
        workspace.columnconfigure(0, weight=3)
        workspace.columnconfigure(1, weight=2)
        send = ttk.Frame(workspace, style='Panel.TFrame', padding=16)
        send.grid(row=0, column=0, sticky='nsew', padx=(0, 8))
        receive = ttk.Frame(workspace, style='Panel.TFrame', padding=16)
        receive.grid(row=0, column=1, sticky='nsew', padx=(8, 0))

#§E1A
        ttk.Label(send, text='Enviar contenido', style='Heading.TLabel').pack(anchor='w')
        for title, variable in (('IPv4 del destinatario', self.ip),
                                ('Huella SHA-256 del destinatario', self.fp)):
            ttk.Label(send, text=title).pack(anchor='w', pady=(6, 2))
            entry = ttk.Entry(send, textvariable=variable, width=24, font=('Consolas', 10))
            entry.pack(fill='x')
            if variable is self.ip:
                entry.focus_set()

#§E2A
        ttk.Label(send, text='Mensaje').pack(anchor='w', pady=(6, 2))
        self.msg = self.text_area(send, height=3, font=('Segoe UI', 10))
        self.msg.pack(fill='x')
        files = ttk.Frame(send, style='Panel.TFrame')
        files.pack(fill='x', pady=(7, 0))
        ttk.Button(files, text='Elegir archivo', command=self.choose).pack(side='left')
        ttk.Button(files, text='Usar texto', command=self.clear).pack(side='left', padx=6)
        self.label = ttk.Label(files, text='Modo texto', style='Muted.TLabel', wraplength=150)
        self.label.pack(side='left')
        self.send_button = ttk.Button(send, text='Cifrar y enviar', command=self.start_send,
                                      style='Accent.TButton')
        self.send_button.pack(fill='x', pady=(8, 0))
        ttk.Label(send, textvariable=self.send_status, style='Muted.TLabel',
                  wraplength=390).pack(anchor='w', pady=(5, 0))

#§R0A
        ttk.Label(receive, text='Recepción', style='Heading.TLabel').pack(anchor='w')
        ttk.Label(receive, textvariable=self.receiver_status,
                  style='Status.TLabel').pack(anchor='w', pady=(8, 5))
        self.receiver_button = ttk.Button(receive, text='Iniciar receptor',
                                          command=self.start_server)
        self.receiver_button.pack(anchor='w')
        ttk.Label(receive, text='Huella pública de esta sesión').pack(anchor='w', pady=(12, 2))
        self.local_fingerprint = red.fingerprint(self.pem)
        fingerprint = self.text_area(receive, height=2, font=('Consolas', 10), wrap='char')
        fingerprint.insert('1.0', self.local_fingerprint[:32] + '\n' + self.local_fingerprint[32:])
        fingerprint.configure(state='disabled')
        fingerprint.pack(fill='x')
        ttk.Button(receive, text='Copiar huella', command=self.copy_fingerprint).pack(
            anchor='w', pady=(5, 0))
        ttk.Label(receive, text='Cambia al cerrar y volver a abrir el programa.\n'
                                'Compártela por un canal confiable.',
                  style='Muted.TLabel').pack(anchor='w', pady=(4, 0))
        ttk.Label(receive, text='Prueba de alteración del envío').pack(anchor='w', pady=(12, 2))
        ttk.Combobox(receive, textvariable=self.tamper, state='readonly',
                     values=('Sin alterar', 'BLAKE2b', 'SHA-512', 'SHA-384')).pack(fill='x')

#§I5
        report = ttk.Frame(page, style='Panel.TFrame', padding=(16, 10))
        report.pack(fill='both', expand=True, pady=(14, 0))
        ttk.Label(report, text='Registro de operaciones',
                  style='Heading.TLabel').pack(anchor='w', pady=(0, 5))
        scrollbar = ttk.Scrollbar(report)
        scrollbar.pack(side='right', fill='y')
        self.logs = self.text_area(report, height=4, font=('Consolas', 10),
                                   yscrollcommand=scrollbar.set)
        self.logs.configure(state='disabled')
        self.logs.tag_configure('success', foreground='#78e6d2')
        self.logs.tag_configure('error', foreground='#fda4af')
        self.logs.tag_configure('detail', foreground='#b4c9e4')
        self.logs.pack(side='left', fill='both', expand=True)
        scrollbar.configure(command=self.logs.yview)
        root.after(100, self.poll)

#§I6
    def text_area(self, parent, height, font, wrap='word', **options):
        return tk.Text(parent, height=height, font=font, wrap=wrap, bg='#0d1728',
                       fg='#e6edf7', insertbackground='#e6edf7', selectbackground='#31537a',
                       relief='flat', highlightthickness=1, highlightbackground='#324562',
                       highlightcolor='#5eead4', padx=8, pady=5, **options)

    def copy_fingerprint(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.local_fingerprint)
        self.log('Huella propia copiada al portapapeles')

#§I7
    def log(self,s): self.q.put(('log',s))
    def poll(self):
        while not self.q.empty():
            kind,value=self.q.get()
            if kind=='log':
                if value.startswith(('ERROR', 'RECHAZADO', 'Respuesta: ERROR')):
                    tag = 'error'
                elif 'correcto' in value or value.startswith(('Respuesta: OK', 'Documento guardado')):
                    tag = 'success'
                else:
                    tag = 'detail'
                self.logs.configure(state='normal')
                self.logs.insert('end', value + '\n', tag)
                self.logs.see('end')
                self.logs.configure(state='disabled')
            elif kind == 'receiver_status':
                if not self.receiver_stop.is_set():
                    self.receiver_status.set(value)
            elif kind == 'receiver_finished':
                self.running = False
                self.receiver_status.set('Receptor inactivo')
                self.receiver_button.configure(text='Iniciar receptor', command=self.start_server)
                self.receiver_button.state(['!disabled'])
            elif kind == 'send_finished':
                self.send_status.set(value)
                self.send_button.state(['!disabled'])
            elif kind=='alert':
                title,text=value
                messagebox.showerror(title,text)
            elif kind=='received':
                kind,name,data=value
                if kind=='text': messagebox.showinfo('Mensaje validado',data.decode('utf-8',errors='replace'))
                else:
                    path=filedialog.asksaveasfilename(initialfile=Path(name.replace('\\','/')).name)
                    if path:
                        try: Path(path).write_bytes(data); self.log('Documento guardado: '+path)
                        except OSError as e: self.log(str(e))
        self.root.after(100,self.poll)
#§E2B
    def choose(self):
        p=filedialog.askopenfilename()
        if p:
            self.file = Path(p)
            filename = self.file.name
            self.label.configure(text=filename if len(filename) <= 32 else filename[:29] + '…')
            self.msg.configure(state='disabled')
    def clear(self):
        self.file = None
        self.label.configure(text='Modo texto')
        self.msg.configure(state='normal')
        self.msg.focus_set()
#§E2C
    def start_send(self):
        if self.send_button.instate(['disabled']):
            return
        try:
            ip=str(ipaddress.IPv4Address(self.ip.get().strip()))
            fp=self.fp.get().strip().lower()
            if len(fp)!=64 or any(c not in '0123456789abcdef' for c in fp):
                raise ValueError('Huella inválida')
            file = self.file
            data = None if file else self.msg.get('1.0', 'end-1c').encode()
            if data == b'':
                raise ValueError('Escribe un mensaje')
        except ValueError as error:
            self.send_status.set(str(error))
            self.log('ERROR: ' + str(error))
            return
        self.send_button.state(['disabled'])
        self.send_status.set('Preparando y enviando contenido…')
        threading.Thread(target=self.send_content, args=(ip, fp, file, data, self.tamper.get()),
                         daemon=True).start()

    def send_content(self, ip, fp, file, data, tamper):
        try:
            if file:
                with file.open('rb') as source:
                    data = source.read(MAX_CONTENT_BYTES + 1)
            if len(data) > MAX_CONTENT_BYTES:
                raise ValueError('Máximo 50 MiB')
            name, kind = (file.name, 'file') if file else ('mensaje.txt', 'text')
            status = self.sender(ip, fp, data, name, kind, tamper)
        except (OSError, ValueError) as error:
            self.log('ERROR envío: ' + str(error))
            status = 'No se pudo preparar el contenido'
        self.q.put(('send_finished', status))

#§E1B
    def sender(self,ip,fp,data,name,kind,tamper):
        try:
            with socket.create_connection((ip,red.PORT),timeout=15) as s:
                s.settimeout(60); self.log('IP: '+ip+' | MAC: '+red.mac(ip)); red.send(s,b'PUBLIC_KEY'); pem=red.receive(s)
                crypto.check(red.fingerprint(pem),fp,'Huella RSA'); self.log('Llave pública verificada')
                p=crypto.encrypt(data,name,kind,pem,self.log,test_sha384=(tamper=='SHA-384'))
                if tamper in ('BLAKE2b','SHA-512'):
                    field={'BLAKE2b':'blake2','SHA-512':'sha512'}[tamper]
                    p[field]=('0' if p[field][0]!='0' else '1')+p[field][1:]
                    self.log('Prueba: se modificó '+field)
                red.send(s,json.dumps(p).encode())
                response = red.receive(s).decode()
                self.log('Respuesta: ' + response)
                if response == 'OK: contenido validado':
                    return 'Contenido validado por el receptor'
                return 'El receptor rechazó el envío'
        except Exception as e:
            self.log('ERROR envío: '+str(e))
            return 'Falló el envío. Consulta el registro.'
#§R1
    def start_server(self):
        if self.running: return
        self.running = True
        self.receiver_stop.clear()
        self.receiver_status.set('Iniciando receptor…')
        self.receiver_button.configure(text='Dejar de escuchar', command=self.stop_server)
        threading.Thread(target=self.server, daemon=True).start()

    def stop_server(self):
        self.receiver_button.state(['disabled'])
        self.receiver_status.set('Deteniendo receptor…')
        with self.receiver_lock:
            self.receiver_stop.set()
            if self.receiver_connection is not None:
                try:
                    self.receiver_connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

#§R2
    def receive_content(self,s):
        if red.receive(s)!=b'PUBLIC_KEY': raise ValueError('Solicitud inválida')
        red.send(s,self.pem)
        raw_packet=red.receive(s)
        INBOX.mkdir(exist_ok=True)
        enc=INBOX/('paquete_'+str(threading.get_ident())+'.enc')
        enc.write_bytes(raw_packet); self.log('Paquete cifrado guardado: '+str(enc))
        def discard():
            if enc.exists():
                enc.unlink(); self.log('Archivo cifrado eliminado: '+enc.name)
        try:
            packet=json.loads(enc.read_bytes())
            if not isinstance(packet,dict) or packet.get('kind') not in ('text','file'):
                raise ValueError('Tipo de contenido inválido')
            name=packet.get('name')
            if not isinstance(name,str) or not name or '\x00' in name:
                raise ValueError('Nombre de contenido inválido')
            data=crypto.decrypt(packet,self.key,self.log,discard)
            if len(data)>MAX_CONTENT_BYTES: raise ValueError('Máximo 50 MiB')
            return packet['kind'],name,data
        finally:
            discard()
#§R3
    def server(self):
        try:
            with socket.socket() as srv:
                srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); srv.bind(('0.0.0.0',red.PORT)); srv.listen(5); self.log('Receptor escuchando puerto '+str(red.PORT))
                srv.settimeout(0.2)
                self.q.put(('receiver_status', f'Escuchando en TCP {red.PORT}'))
                while not self.receiver_stop.is_set():
                    try:
                        s,addr=srv.accept()
                    except socket.timeout:
                        continue
                    with s:
                        with self.receiver_lock:
                            if self.receiver_stop.is_set():
                                break
                            self.receiver_connection = s
                        s.settimeout(60)
                        try:
                            self.log('Emisor: '+addr[0]+' | MAC: '+red.mac(addr[0]))
                            content = self.receive_content(s)
                            with self.receiver_lock:
                                if self.receiver_stop.is_set():
                                    break
                                self.q.put(('received', content))
                        except Exception as e:
                            if self.receiver_stop.is_set():
                                break
                            self.log('RECHAZADO: '+str(e)+' | mensaje eliminado')
                            title='Vulneración detectada' if 'SHA-384' in str(e) else 'Comunicación alterada'
                            self.q.put(('alert',(title,str(e)+'\nEl mensaje fue eliminado.')))
                            try: red.send(s,('ERROR: '+str(e)).encode())
                            except OSError: pass
                        else:
                            try: red.send(s,b'OK: contenido validado')
                            except OSError as e: self.log('Contenido validado. Error al confirmar al emisor: '+str(e))
                        finally:
                            with self.receiver_lock:
                                self.receiver_connection = None
            self.log(f'Receptor detenido. Puerto TCP {red.PORT} liberado.')
        except Exception as e: self.log('ERROR receptor: '+str(e))
        finally:
            self.q.put(('receiver_finished', None))
#§I8
if __name__=='__main__':
    root=tk.Tk(); App(root); root.mainloop()
