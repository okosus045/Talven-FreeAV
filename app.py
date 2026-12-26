"""Native Tk interface for the FreeAV second-opinion scanner."""
from __future__ import annotations
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
import queue, threading, shutil, time
from freeav import scan, quarantine, restore, list_quarantine, VERSION

BG='#10151D'; PANEL='#18212C'; EDGE='#263747'; TEXT='#E9F0F6'; MUTED='#9CAFC2'; ACCENT='#45BCD0'; WARN='#F4B96A'; RED='#F08484'; GREEN='#77D7AC'

class Window:
    def __init__(self,root):
        self.root=root; root.title('Talven FreeAV'); root.geometry('1040x690'); root.minsize(820,570); root.configure(bg=BG)
        self.events=queue.Queue(); self.stop=threading.Event(); self.running=False; self.report=None; self.history=[]; self.rows={}; self.quarantine_rows={}; self.hash_db=None
        self.style=ttk.Style(root); self.style.theme_use('clam')
        for w in ('TFrame','TLabel','TCheckbutton','TNotebook','TNotebook.Tab','TButton','Treeview','Treeview.Heading','TEntry'):
            self.style.configure(w,background=PANEL,foreground=TEXT,font=('Segoe UI',10))
        self.style.configure('TFrame',background=BG)
        self.style.configure('TNotebook',background=BG,borderwidth=0)
        self.style.configure('TNotebook.Tab',padding=(18,10),background=PANEL,foreground=MUTED)
        self.style.map('TNotebook.Tab',background=[('selected',EDGE)],foreground=[('selected',TEXT)])
        self.style.configure('TButton',padding=(12,8),borderwidth=0,background=EDGE,foreground=TEXT)
        self.style.map('TButton',background=[('active','#334C60'),('disabled','#202A34')],foreground=[('disabled','#667585')])
        self.style.configure('Primary.TButton',background=ACCENT,foreground=BG,font=('Segoe UI',10,'bold'))
        self.style.map('Primary.TButton',background=[('active','#72D5E2'),('disabled','#354650')])
        self.style.configure('Treeview',background=PANEL,fieldbackground=PANEL,foreground=TEXT,rowheight=29,borderwidth=0)
        self.style.configure('Treeview.Heading',background=EDGE,foreground=TEXT,relief='flat')
        self.style.map('Treeview',background=[('selected','#36556B')],foreground=[('selected',TEXT)])
        self.style.configure('TEntry',fieldbackground=PANEL,foreground=TEXT,insertcolor=TEXT,bordercolor=EDGE,padding=7)
        self.style.configure('Horizontal.TProgressbar',troughcolor=PANEL,background=ACCENT,borderwidth=0)
        self.style.configure('TCheckbutton',background=BG,foreground=TEXT,padding=5)
        self.style.map('TCheckbutton',background=[('active',BG)])
        header=tk.Frame(root,bg=BG);header.pack(fill='x',padx=25,pady=(16,8))
        tk.Label(header,text='◈',fg=ACCENT,bg=BG,font=('Segoe UI',32,'bold')).pack(side='left',padx=(0,12))
        title=tk.Frame(header,bg=BG);title.pack(side='left')
        tk.Label(title,text='TALVEN  FREEAV',bg=BG,fg=TEXT,font=('Segoe UI',21,'bold')).pack(anchor='w')
        tk.Label(title,text='Local second-opinion security scanner',bg=BG,fg=MUTED,font=('Segoe UI',10)).pack(anchor='w')
        self.engine=tk.Label(header,text='',bg=PANEL,fg=WARN,font=('Segoe UI',10,'bold'),padx=12,pady=8);self.engine.pack(side='right')
        self.update_engine()
        self.tabs=ttk.Notebook(root);self.tabs.pack(fill='both',expand=True,padx=25,pady=(0,10))
        self.scan_tab=ttk.Frame(self.tabs);self.quar_tab=ttk.Frame(self.tabs);self.history_tab=ttk.Frame(self.tabs)
        for t,n in [(self.scan_tab,'  Scan  '),(self.quar_tab,'  Quarantine  '),(self.history_tab,'  Session history  ')]: self.tabs.add(t,text=n)
        self.build_scan();self.build_quarantine();self.build_history();self.refresh_quarantine()
        footer=tk.Frame(root,bg=BG);footer.pack(fill='x',padx=25,pady=(0,9))
        tk.Label(footer,text=f'Free and open-source  •  v{VERSION}',bg=BG,fg=MUTED,font=('Segoe UI',9)).pack(side='left')
        tk.Label(footer,text='Does not replace real-time protection.',bg=BG,fg=WARN,font=('Segoe UI',9)).pack(side='right')
        root.protocol('WM_DELETE_WINDOW',self.close);root.after(80,self.poll)

    def update_engine(self):
        engine=shutil.which('clamscan') or shutil.which('clamscan.exe')
        self.engine.config(text=('●  ClamAV executable found' if engine else '●  ClamAV not installed'),fg=GREEN if engine else WARN)

    def label(self,parent,text,size=10,color=MUTED,weight='normal'):
        return tk.Label(parent,bg=BG,fg=color,text=text,font=('Segoe UI',size,weight),anchor='w')

    def pack_tree(self,tree,parent):
        scrollbar=ttk.Scrollbar(parent,orient='vertical',command=tree.yview)
        scrollbar.pack(side='right',fill='y')
        tree.configure(yscrollcommand=scrollbar.set)
        tree.pack(side='left',fill='both',expand=True)

    def build_scan(self):
        top=ttk.Frame(self.scan_tab);top.pack(fill='x',pady=(13,8))
        self.label(top,'Scan a file or folder',16,TEXT,'bold').pack(anchor='w')
        self.label(top,'No files are moved or deleted automatically. Choose only the data you want to inspect.').pack(anchor='w',pady=(3,8))
        self.path=tk.StringVar();row=ttk.Frame(top);row.pack(fill='x')
        ttk.Entry(row,textvariable=self.path).pack(side='left',fill='x',expand=True,padx=(0,7))
        ttk.Button(row,text='File…',command=self.pick_file).pack(side='left',padx=3)
        ttk.Button(row,text='Folder…',command=self.pick_dir).pack(side='left',padx=3)
        self.hash_on=tk.BooleanVar(value=True);self.clam_on=tk.BooleanVar(value=True);self.ind_on=tk.BooleanVar(value=True)
        modules=ttk.Frame(top);modules.pack(fill='x',pady=(8,0))
        for text,var in [('ClamAV signatures',self.clam_on),('Local SHA-256',self.hash_on),('File indicators',self.ind_on)]: ttk.Checkbutton(modules,text=text,variable=var).pack(side='left',padx=(0,14))
        ttk.Button(modules,text='Hash database…',command=self.pick_hashes).pack(side='right')
        actions=ttk.Frame(top);actions.pack(fill='x',pady=(8,0))
        self.start_button=ttk.Button(actions,text='Start scan',style='Primary.TButton',command=self.start);self.start_button.pack(side='left')
        self.stop_button=ttk.Button(actions,text='Stop',command=self.cancel,state='disabled');self.stop_button.pack(side='left',padx=7)
        self.state=tk.StringVar(value='Ready • choose a file or folder')
        ttk.Label(actions,textvariable=self.state,background=BG,foreground=MUTED).pack(side='left',padx=12,fill='x')
        self.bar=ttk.Progressbar(top,mode='indeterminate');self.bar.pack(fill='x',pady=(10,0))
        cards=ttk.Frame(self.scan_tab);cards.pack(fill='x',pady=(4,10));self.cardvalues=[]
        for name,color in [('FILES INSPECTED',ACCENT),('FINDINGS',WARN),('SKIPPED / ERRORS',MUTED)]:
            c=tk.Frame(cards,bg=PANEL,highlightthickness=1,highlightbackground=EDGE);c.pack(side='left',fill='x',expand=True,padx=(0,8))
            tk.Label(c,text=name,bg=PANEL,fg=MUTED,font=('Segoe UI',9,'bold')).pack(anchor='w',padx=13,pady=(7,0))
            val=tk.StringVar(value='0');self.cardvalues.append(val);tk.Label(c,textvariable=val,bg=PANEL,fg=color,font=('Segoe UI',21,'bold')).pack(anchor='w',padx=13,pady=(1,5))
        scan_table=ttk.Frame(self.scan_tab);scan_table.pack(fill='both',expand=True)
        self.tree=ttk.Treeview(scan_table,height=3,columns=('level','file','source','reason'),show='headings',selectmode='browse')
        for name,label,w in [('level','Finding',110),('file','File',220),('source','Engine',130),('reason','Evidence',370)]:self.tree.heading(name,text=label);self.tree.column(name,width=w,minwidth=70,stretch=name in ('file','reason'))
        self.tree.tag_configure('malware_match',foreground=RED);self.tree.tag_configure('hash_match',foreground=WARN);self.tree.tag_configure('suspicious',foreground=WARN);self.tree.tag_configure('test',foreground=GREEN)
        self.pack_tree(self.tree,scan_table);self.tree.bind('<<TreeviewSelect>>',self.select_finding)
        bottom=ttk.Frame(self.scan_tab);bottom.pack(fill='x',pady=(8,2))
        self.review_button=ttk.Button(bottom,text='Review / quarantine',command=self.quar_finding,state='disabled');self.review_button.pack(side='left')
        ttk.Button(bottom,text='Save report…',command=self.save_report).pack(side='left',padx=8)
        ttk.Button(bottom,text='Scan notes…',command=self.show_notes).pack(side='right')

    def build_quarantine(self):
        self.label(self.quar_tab,'Quarantine',16,TEXT,'bold').pack(anchor='w',pady=(14,4))
        self.label(self.quar_tab,'Files are isolated only by your explicit choice. Restore creates a new copy, never overwriting.').pack(anchor='w',pady=(0,12))
        quarantine_table=ttk.Frame(self.quar_tab);quarantine_table.pack(fill='both',expand=True)
        self.qtree=ttk.Treeview(quarantine_table,height=5,columns=('id','name','size'),show='headings',selectmode='browse')
        for key,label,w in [('id','Entry',240),('name','Original path',480),('size','Bytes',100)]:self.qtree.heading(key,text=label);self.qtree.column(key,width=w,stretch=key=='name')
        self.pack_tree(self.qtree,quarantine_table)
        row=ttk.Frame(self.quar_tab);row.pack(fill='x',pady=8)
        ttk.Button(row,text='Refresh',command=self.refresh_quarantine).pack(side='left');ttk.Button(row,text='Restore copy…',command=self.restore_selected).pack(side='left',padx=8)

    def build_history(self):
        self.label(self.history_tab,'Session history',16,TEXT,'bold').pack(anchor='w',pady=(14,4))
        self.label(self.history_tab,'Private history stays in RAM; export only when you choose.').pack(anchor='w',pady=(0,10))
        history_table=ttk.Frame(self.history_tab);history_table.pack(fill='both',expand=True)
        self.htree=ttk.Treeview(history_table,height=5,columns=('time','root','files','findings','status'),show='headings',selectmode='browse')
        for key,label,w in [('time','Time',150),('root','Target',390),('files','Files',90),('findings','Findings',90),('status','Status',150)]:self.htree.heading(key,text=label);self.htree.column(key,width=w,stretch=key=='root')
        self.pack_tree(self.htree,history_table);ttk.Button(self.history_tab,text='Export selected…',command=self.export_history).pack(anchor='w',pady=8)

    def pick_file(self):
        p=filedialog.askopenfilename(parent=self.root)
        if p:self.path.set(p)
    def pick_dir(self):
        p=filedialog.askdirectory(parent=self.root)
        if p:self.path.set(p)
    def pick_hashes(self):
        p=filedialog.askopenfilename(parent=self.root,filetypes=[('JSON rules','*.json'),('All files','*')])
        if p:self.hash_db=p;messagebox.showinfo('Hash database','Local SHA-256 rules selected. They will be validated on scan.',parent=self.root)
    def set_running(self,on):
        self.running=on;self.start_button.config(state='disabled' if on else 'normal');self.stop_button.config(state='normal' if on else 'disabled')
        if on:self.bar.start(14)
        else:self.bar.stop()
        self.select_finding()
    def reset_rows(self):
        self.tree.delete(*self.tree.get_children());self.rows.clear();self.report=None
        for v in self.cardvalues:v.set('0')
    def start(self):
        if not self.path.get().strip():messagebox.showwarning('Select target','Choose a file or folder first.',parent=self.root);return
        flags=(self.hash_on.get(),self.ind_on.get(),self.clam_on.get())
        if not any(flags):messagebox.showwarning('No modules','Enable at least one scan module.',parent=self.root);return
        root=self.path.get();hashes=self.hash_db;self.reset_rows();self.stop=threading.Event();self.set_running(True);self.state.set('Scanning…')
        def worker():
            last=[0.0]
            def progress(n,s,p,f):
                now=time.monotonic()
                if now-last[0]>.12:last[0]=now;self.events.put(('progress',n,s,str(p),f))
            try:self.events.put(('done',scan(root,hashes=hashes,use_hash=flags[0],indicators=flags[1],use_clam=flags[2],cancel=self.stop,progress=progress)))
            except Exception as e:self.events.put(('error',str(e)))
        threading.Thread(target=worker,daemon=True).start()
    def cancel(self):
        self.stop.set();self.state.set('Stopping safely…');self.stop_button.config(state='disabled')
    def poll(self):
        try:
            while True:
                event=self.events.get_nowait();kind=event[0]
                if kind=='progress':
                    _,n,s,p,f=event;self.cardvalues[0].set(str(n));self.cardvalues[1].set(str(f));self.cardvalues[2].set(str(s));self.state.set('Inspecting '+Path(p).name[:45])
                elif kind=='done':self.finish(event[1])
                elif kind=='error':self.set_running(False);self.state.set('Error');messagebox.showerror('Scan failed',event[1],parent=self.root)
        except queue.Empty:pass
        self.root.after(80,self.poll)
    def finish(self,r):
        self.report=r;self.set_running(False)
        for f in r.findings:
            iid=self.tree.insert('', 'end',values=(f.level,Path(f.path).name,f.source,f.message),tags=(f.level,));self.rows[iid]=f
        self.cardvalues[0].set(str(r.inspected));self.cardvalues[1].set(str(len(r.findings)));self.cardvalues[2].set(str(r.skipped+r.clam_errors))
        status='Cancelled' if r.cancelled else 'Partial scan' if r.skipped or r.clam_errors or (r.clam_enabled and not r.clam_available) else 'Scan finished'
        self.state.set(status+' • '+str(len(r.findings))+' findings')
        idx=str(len(self.history));self.history.append(r);self.htree.insert('', 'end',iid=idx,values=(time.strftime('%Y-%m-%d %H:%M'),r.root,r.inspected,len(r.findings),status))
    def select_finding(self,event=None):self.review_button.config(state='normal' if not self.running and self.tree.selection() else 'disabled')
    def quar_finding(self):
        ids=self.tree.selection()
        if not ids:return
        f=self.rows[ids[0]]
        if not messagebox.askyesno('Confirm quarantine',f'{f.path}\n\n{f.level}: {f.message}\n\nMove the selected file to local quarantine? A suspicion is not proof of malware.',parent=self.root):return
        try:
            entry=quarantine(f.path,f.sha256);self.refresh_quarantine();messagebox.showinfo('Quarantined',f'Entry: {entry}\nFile moved; no permanent deletion.',parent=self.root)
        except Exception as e:messagebox.showerror('Could not quarantine',str(e),parent=self.root)
    def refresh_quarantine(self):
        self.qtree.delete(*self.qtree.get_children());self.quarantine_rows.clear()
        for m in list_quarantine():
            iid=self.qtree.insert('', 'end',values=(m['id'],m.get('original',''),m.get('size',0)));self.quarantine_rows[iid]=m
    def restore_selected(self):
        ids=self.qtree.selection()
        if not ids:return
        m=self.quarantine_rows[ids[0]]
        if not messagebox.askyesno('Restore warning','Restored files may be dangerous. Only restore to a new location if you trust this file. Continue?',parent=self.root):return
        p=filedialog.asksaveasfilename(parent=self.root,initialfile=Path(m['original']).name+'.restored')
        if not p:return
        try:restore(m['id'],p);messagebox.showinfo('Restored copy','Hash verified. Quarantined copy retained.',parent=self.root)
        except Exception as e:messagebox.showerror('Restore failed',str(e),parent=self.root)
    def save(self,r):
        p=filedialog.asksaveasfilename(parent=self.root,defaultextension='.json',filetypes=[('JSON report','*.json')])
        if not p:return
        try:
            with Path(p).open('x',encoding='utf-8') as handle:handle.write(r.to_json())
            messagebox.showinfo('Saved','Report saved locally. Review private file paths before sharing.',parent=self.root)
        except OSError as e:messagebox.showerror('Save failed',str(e),parent=self.root)
    def save_report(self):
        if self.report:self.save(self.report)
        else:messagebox.showinfo('Report','Run a scan first.',parent=self.root)
    def export_history(self):
        ids=self.htree.selection()
        if ids:self.save(self.history[int(ids[0])])
    def show_notes(self):
        if not self.report:return
        win=tk.Toplevel(self.root);win.title('Scan notes');win.geometry('680x390');win.configure(bg=BG)
        t=tk.Text(win,bg=PANEL,fg=TEXT,wrap='word',padx=12,pady=10);t.pack(fill='both',expand=True,padx=10,pady=10);t.insert('1.0','\n\n'.join(self.report.notes) or 'No additional notes. A scan does not guarantee absence of malware.');t.config(state='disabled')
    def close(self):
        if self.running:
            self.cancel();self.root.after(150,self.close);return
        self.root.destroy()

def main():
    root=tk.Tk();Window(root);root.mainloop()
if __name__=='__main__':main()
