import {useRef,useState} from 'react';
import {Archive, CheckCircle2, AlertTriangle, XCircle, UploadCloud, FileCode2, Download, ShieldCheck, Languages} from 'lucide-react';

type Finding={severity:string;code:string;path:string;message:string;line?:number};
type Report={id:string;source_filename:string;source_sha256:string;archive:{file_count:number;expanded_bytes:number;extension_counts:Record<string,number>};moddesc:{desc_version:string|null};inventory:{xml:string[];lua:string[];i3d:string[];shader_references:string[];mask_references:string[];mask_files:string[]};findings:Finding[];patches:{path:string;before:string;after:string}[];limitations:string[]};
export default function App(){
 const [file,setFile]=useState<File|null>(null),[rights,setRights]=useState(false),[busy,setBusy]=useState(false),[report,setReport]=useState<Report|null>(null),[error,setError]=useState(''),[lang,setLang]=useState<'pl'|'en'>('pl');
 const input=useRef<HTMLInputElement>(null);
 const t=(pl:string,en:string)=>lang==='pl'?pl:en;
 async function run(){
  if(!file||!rights)return; setBusy(true);setError('');setReport(null);
  const fd=new FormData();fd.append('file',file);fd.append('rights_confirmed','true');
  try{const res=await fetch('/api/analyze',{method:'POST',body:fd});const data=await res.json();if(!res.ok)throw new Error(data.detail||'Analysis failed');setReport(data);}
  catch(e){setError(e instanceof Error?e.message:'Unknown error');}finally{setBusy(false);}
 }
 const url=(suffix:string)=>report?`/api/conversions/${report.id}/${suffix}`:'#';
 const severity=(s:string)=>s==='auto_fixed'||s==='info'?'good':s==='blocker'?'bad':'warn';
 return <main className="shell">
  <header><div className="brand"><div className="logo"><Archive/></div><div><h1>FS22 <span>→</span> FS25</h1><p>MOD CONVERTER <b>· MVP 0.1</b></p></div></div><button className="lang" onClick={()=>setLang(lang==='pl'?'en':'pl')}><Languages size={16}/>{lang==='pl'?'PL / EN':'EN / PL'}</button></header>
  <section className="hero"><div><div className="eyebrow">{t('NARZĘDZIE DLA MODDERÓW','TOOL FOR MODDERS')}</div><h2>{t('Przenieś analizę moda na wyższy poziom.','Bring your mod analysis to the next level.')}</h2><p>{t('Bezpieczna analiza ZIP, raport zgodności i ostrożne poprawki XML. Modele, UV/UDIM i Lua pozostają pod kontrolą moddera.','Safe ZIP inspection, compatibility report and cautious XML patches. Models, UV/UDIM and Lua remain under the modder’s control.')}</p></div><div className="hero-tag"><ShieldCheck/><span>{t('SAFE PATCHING','SAFE PATCHING')}</span></div></section>
  <section className="panel">
   <div className="section-title"><div><span className="step">01</span><h3>{t('Wgraj archiwum moda','Upload mod archive')}</h3></div><span className="limit">ZIP · MAX 500 MB</span></div>
   <div className="drop" onDragOver={e=>e.preventDefault()} onDrop={e=>{e.preventDefault();const f=e.dataTransfer.files[0];if(f)setFile(f);}}>
    <input ref={input} type="file" accept=".zip,application/zip" hidden onChange={e=>setFile(e.target.files?.[0]||null)}/>
    <div className="upload-icon"><UploadCloud/></div><strong>{file?file.name:t('Przeciągnij ZIP tutaj','Drop your ZIP here')}</strong><p>{file?`${(file.size/1024/1024).toFixed(1)} MB`:t('lub wybierz plik z dysku','or select a file from your computer')}</p><button className="secondary" onClick={()=>input.current?.click()}>{t('Wybierz ZIP','Choose ZIP')}</button>
   </div>
   <label className="consent"><input type="checkbox" checked={rights} onChange={e=>setRights(e.target.checked)}/><span>{t('Mam prawa lub zgodę autora na konwersję tego moda.','I own the rights or have the author’s permission to convert this mod.')}</span></label>
   <div className="actions"><button className="primary" disabled={!file||!rights||busy} onClick={run}>{busy?t('Analizowanie…','Analyzing…'):t('Analizuj i przygotuj ZIP','Analyze & prepare ZIP')}</button><span>{t('Oryginalny plik nie jest nadpisywany.','Original archive is never overwritten.')}</span></div>
   {error&&<div className="error"><XCircle size={17}/>{error}</div>}
  </section>
  {report&&<section className="panel results">
   <div className="section-title"><div><span className="step">02</span><h3>{t('Wyniki analizy','Analysis results')}</h3></div><span className="limit">ID {report.id.slice(0,8)}</span></div>
   <div className="stats"><div><b>{report.archive.file_count}</b><span>{t('Pliki','Files')}</span></div><div><b>{report.inventory.xml.length}</b><span>XML</span></div><div><b>{report.inventory.i3d.length}</b><span>I3D</span></div><div><b>{report.inventory.lua.length}</b><span>LUA</span></div><div><b>{report.moddesc.desc_version??'—'}</b><span>descVersion</span></div></div>
   <div className="downloads"><a href={url('report.html')} target="_blank"><FileCode2 size={17}/>{t('Raport HTML','HTML report')}</a><a href={url('report.json')}><Download size={17}/>JSON</a><a href={url('patched.zip')}><Archive size={17}/>{t('Pobierz ZIP','Download ZIP')}</a></div>
   <h4>{t('Ustalenia','Findings')} ({report.findings.length})</h4>
   <div className="findings">{report.findings.map((f,i)=><article className="finding" key={i}><div className={`sev ${severity(f.severity)}`}>{severity(f.severity)==='good'?<CheckCircle2/>:severity(f.severity)==='bad'?<XCircle/>:<AlertTriangle/>}</div><div><div className="finding-head"><b>{f.code}</b><span>{f.path}{f.line?` · line ${f.line}`:''}</span></div><p>{f.message}</p></div></article>)}</div>
   <h4>{t('Inwentaryzacja plików','File inventory')}</h4><div className="inventory">{Object.entries(report.archive.extension_counts).sort((a,b)=>b[1]-a[1]).map(([ext,n])=><span key={ext}><b>{ext}</b>{n}</span>)}</div>
   <div className="note"><AlertTriangle size={17}/><div><b>{t('Ważne ograniczenie MVP','Important MVP limitation')}</b><p>{t('Wartość FS25 descVersion nie jest zgadywana. Dopóki nie skonfigurujesz zweryfikowanej wartości, ZIP pozostaje niezmieniony. Brak automatycznej konwersji I3D, UDIM, shaderów i Lua.','FS25 descVersion is not guessed. Until a verified value is configured, the ZIP remains unchanged. No automatic I3D, UDIM, shader or Lua conversion.')}</p></div></div>
  </section>}
  <footer>FS22 → FS25 CONVERTER <span>·</span> {t('Lokalny prototyp · nie do publicznego wdrożenia bez hardeningu','Local prototype · not production-ready')}</footer>
 </main>
}
