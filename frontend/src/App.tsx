import { useEffect, useMemo, useState } from 'react'
import { Activity, Archive, Bell, BookOpen, BriefcaseBusiness, CheckCircle2, ChevronDown, CircleHelp, Download, FileSearch, Fingerprint, FolderKanban, LayoutDashboard, LockKeyhole, Plus, Search, ShieldCheck, ShieldEllipsis, Upload, Users, X, RefreshCw } from 'lucide-react'

const API = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000'
type CaseItem = { id: string; title: string; description: string; status: string; created_at: string }
type EvidenceItem = { id: string; case_id: string; filename: string; sha256_hash: string; notes: string; created_at: string; size_bytes?: number }
type VerifyResult = { matches: boolean; stored_sha256: string; computed_sha256: string }

const nav = [
  { label: 'Workspace', items: [['Overview', LayoutDashboard], ['Investigations', FolderKanban], ['Evidence vault', Archive], ['Knowledge graph', Activity]] },
  { label: 'Intelligence', items: [['Entities', Users], ['Research library', BookOpen], ['Search', FileSearch]] },
]

export default function App() {
  const [cases, setCases] = useState<CaseItem[]>([])
  const [evidence, setEvidence] = useState<EvidenceItem[]>([])
  const [query, setQuery] = useState('')
  const [modal, setModal] = useState(false)
  const [title, setTitle] = useState('')
  const [description, setDescription] = useState('')
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [apiOnline, setApiOnline] = useState(false)
  const [view, setView] = useState('Overview')
  const [selectedCase, setSelectedCase] = useState('')
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [notes, setNotes] = useState('')
  const [uploading, setUploading] = useState(false)
  const [verifying, setVerifying] = useState('')
  const [verifyResults, setVerifyResults] = useState<Record<string, VerifyResult>>({})

  async function loadCases() {
    try {
      const r = await fetch(API + '/api/cases')
      if (!r.ok) throw new Error('API error')
      const data: CaseItem[] = await r.json()
      setCases(data)
      setSelectedCase(current => current || data[0]?.id || '')
      setApiOnline(true)
      setError('')
    } catch {
      setApiOnline(false)
      setError('API non raggiungibile. Avvia il backend FastAPI per salvare le indagini.')
    }
  }

  async function loadEvidence(caseId: string) {
    if (!caseId) { setEvidence([]); return }
    try {
      const r = await fetch(API + '/api/cases/' + caseId + '/evidence')
      if (!r.ok) throw new Error('Impossibile caricare le prove')
      setEvidence(await r.json())
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore nel caricamento delle prove')
    }
  }

  useEffect(() => { loadCases() }, [])
  useEffect(() => { loadEvidence(selectedCase) }, [selectedCase])

  async function createCase(e: React.FormEvent) {
    e.preventDefault()
    try {
      const r = await fetch(API + '/api/cases', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ title, description }) })
      if (!r.ok) throw new Error('Creazione non riuscita')
      const created: CaseItem = await r.json()
      setTitle(''); setDescription(''); setModal(false); setSelectedCase(created.id)
      await loadCases()
      setSuccess('Indagine creata correttamente.')
    } catch {
      setError('Impossibile creare l’indagine. Verifica che il backend sia attivo.')
    }
  }

  async function uploadEvidence(e: React.FormEvent) {
    e.preventDefault()
    if (!selectedCase || !selectedFile) return
    setUploading(true); setError(''); setSuccess('')
    const data = new FormData()
    data.append('file', selectedFile)
    data.append('notes', notes)
    try {
      const r = await fetch(API + '/api/cases/' + selectedCase + '/evidence', { method: 'POST', body: data })
      const body = await r.json()
      if (!r.ok) throw new Error(body.detail || 'Caricamento non riuscito')
      setSelectedFile(null); setNotes('')
      const picker = document.getElementById('evidence-file') as HTMLInputElement | null
      if (picker) picker.value = ''
      await loadEvidence(selectedCase)
      setSuccess('Prova caricata. Hash SHA-256 calcolato dal server.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore durante il caricamento')
    } finally { setUploading(false) }
  }

  async function verifyEvidence(id: string) {
    setVerifying(id); setError('')
    try {
      const r = await fetch(API + '/api/evidence/' + id + '/verify', { method: 'POST' })
      const body = await r.json()
      if (!r.ok) throw new Error(body.detail || 'Verifica non riuscita')
      setVerifyResults(current => ({ ...current, [id]: body }))
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore durante la verifica')
    } finally { setVerifying('') }
  }

  const filtered = useMemo(() => cases.filter(c => (c.title + ' ' + c.description).toLowerCase().includes(query.toLowerCase())), [cases, query])
  const active = cases.filter(c => c.status !== 'Closed').length
  const totalEvidence = evidence.length
  const selectedCaseItem = cases.find(c => c.id === selectedCase)

  return <div className="app-shell">
    <aside className="sidebar">
      <div className="brand"><div className="brand-mark">M</div><div><b>MOSAIC</b><small>BY CYBER AWARE</small></div></div>
      <div className="workspace"><span className="avatar">CA</span><div><b>Cyber Aware</b><small>Workspace personale</small></div><ChevronDown size={15}/></div>
      {nav.map(group => <div className="nav-group" key={group.label}><label>{group.label}</label>{group.items.map(([name, Icon]: any) => <button className={'nav-item ' + (view === name ? 'selected' : '')} key={name} onClick={() => setView(name)}><Icon size={17}/>{name}{name === 'Investigations' && <span className="nav-count">{cases.length}</span>}</button>)}</div>)}
      <div className="sidebar-bottom"><div className="security-card"><ShieldCheck size={18}/><b>Secure workspace</b><p>Le tue attività in un unico spazio operativo.</p><span><i/> Local environment</span></div><button className="nav-item"><CircleHelp size={17}/>Help & documentation</button><div className="profile"><div className="avatar">MM</div><div><b>Analyst</b><small>Administrator</small></div><ChevronDown size={15}/></div></div>
    </aside>
    <main className="main">
      <header className="topbar"><div className="crumb">Workspace <span>/</span> <b>{view}</b></div><div className="top-actions"><span className={'connection ' + (apiOnline ? 'online' : '')}><i/>{apiOnline ? 'API connected' : 'API offline'}</span><button className="icon-btn"><Bell size={18}/></button><div className="avatar small">MM</div></div></header>
      <div className="content">
        {error && <div className="notice"><LockKeyhole size={16}/>{error}<button className="notice-close" onClick={() => setError('')}><X size={14}/></button></div>}
        {success && <div className="success-notice"><CheckCircle2 size={16}/>{success}<button className="notice-close" onClick={() => setSuccess('')}><X size={14}/></button></div>}

        {view === 'Evidence vault' ? <>
          <div className="welcome"><div><div className="eyebrow"><span/> DIGITAL FORENSICS / EVIDENCE</div><h1>Evidence Vault<span>.</span></h1><p>Archivia, consulta e verifica l'integrità dei reperti digitali.</p></div><div className="vault-counter"><Fingerprint size={17}/><b>{evidence.length}</b><small>prove nell'indagine selezionata</small></div></div>
          <section className="vault-layout">
            <div className="panel upload-panel">
              <div className="panel-head"><div><h3>Nuova prova</h3><p>Il digest SHA-256 viene calcolato dal backend sui byte ricevuti.</p></div><span className="subtle">MAX 25 MB</span></div>
              <form onSubmit={uploadEvidence}>
                <label className="form-label">Indagine associata</label>
                <select className="vault-input" value={selectedCase} onChange={e => setSelectedCase(e.target.value)} required>
                  <option value="">Seleziona un'indagine</option>
                  {cases.map(c => <option key={c.id} value={c.id}>{c.title}</option>)}
                </select>
                <label className="form-label">File da archiviare</label>
                <label className="file-drop" htmlFor="evidence-file"><Upload size={23}/><b>{selectedFile ? selectedFile.name : 'Seleziona un file o trascinalo qui'}</b><small>{selectedFile ? (selectedFile.size / 1024 / 1024).toFixed(2) + ' MB' : 'Qualsiasi formato · massimo 25 MB'}</small><input id="evidence-file" type="file" onChange={e => setSelectedFile(e.target.files?.[0] || null)} /></label>
                <label className="form-label">Note analista (facoltative)</label>
                <textarea className="vault-input" rows={3} maxLength={5000} value={notes} onChange={e => setNotes(e.target.value)} placeholder="Descrivi provenienza, contesto o osservazioni..."/>
                <button className="primary upload-submit" type="submit" disabled={!selectedCase || !selectedFile || uploading}>{uploading ? 'Caricamento...' : <><Upload size={16}/> Carica e calcola SHA-256</>}</button>
              </form>
            </div>
            <div className="panel integrity-panel"><div className="panel-head"><div><h3>Integrità dei reperti</h3><p>Verifica il file archiviato confrontandolo con l'hash registrato.</p></div><ShieldCheck size={20}/></div><div className="integrity-info"><Fingerprint size={28}/><b>SHA-256</b><p>Ogni caricamento genera un'impronta crittografica a 256 bit. La verifica ricalcola l'hash sul file salvato.</p></div><div className="system-foot"><LockKeyhole size={14}/> Verifica tecnica, non prova da sola la catena di custodia.</div></div>
          </section>
          <section className="section evidence-list-section"><div className="section-head"><div><h2>Reperti archiviati</h2><p>{selectedCaseItem ? 'Indagine: ' + selectedCaseItem.title : 'Seleziona un’indagine per visualizzare le prove.'}</p></div><button className="filter" onClick={() => loadEvidence(selectedCase)}><RefreshCw size={14}/> Aggiorna</button></div>
            <div className="table-wrap"><table className="evidence-table"><thead><tr><th>FILE</th><th>SHA-256</th><th>DATA</th><th>INTEGRITÀ</th><th>AZIONI</th></tr></thead><tbody>
              {evidence.map(item => <tr key={item.id}><td><div className="case-title"><span className="case-icon"><Archive size={16}/></span><div><b>{item.filename}</b><small>{item.notes || 'Nessuna nota'} · ID {item.id.slice(0, 8)}</small></div></div></td><td><code className="hash-value">{item.sha256_hash}</code></td><td>{new Date(item.created_at).toLocaleString('it-IT')}</td><td>{verifyResults[item.id] ? <span className={'verify-status ' + (verifyResults[item.id].matches ? 'verified' : 'mismatch')}>{verifyResults[item.id].matches ? 'Hash corrispondente' : 'Hash differente'}</span> : <span className="verify-status pending">Non verificato</span>}</td><td><div className="evidence-actions"><button className="filter" title="Verifica integrità" onClick={() => verifyEvidence(item.id)} disabled={verifying === item.id}>{verifying === item.id ? '...' : <><Fingerprint size={14}/> Verifica</>}</button><a className="filter download-link" href={API + '/api/evidence/' + item.id + '/download'}><Download size={14}/> Scarica</a></div></td></tr>)}
              {evidence.length === 0 && <tr><td colSpan={5} className="empty"><div className="empty-icon"><Archive size={22}/></div><b>Nessuna prova archiviata</b><p>Seleziona un'indagine e carica il primo reperto digitale.</p></td></tr>}
            </tbody></table></div>
          </section>
        </> : <>
          <div className="welcome"><div><div className="eyebrow"><span/> INVESTIGATION OPERATIONS</div><h1>Good evening, Analyst<span>.</span></h1><p>Una panoramica delle tue attività di intelligence e sicurezza.</p></div><button className="primary" onClick={() => setModal(true)}><Plus size={17}/> Nuova indagine</button></div>
          <div className="stats"><Stat icon={<FolderKanban/>} label="Total investigations" value={cases.length.toString()} note="Nel workspace"/><Stat icon={<Activity/>} label="Active investigations" value={active.toString()} note="Non ancora chiuse"/><Stat icon={<Fingerprint/>} label="Evidence records" value={totalEvidence.toString()} note="Indagine selezionata"/><Stat icon={<ShieldEllipsis/>} label="Workspace status" value={apiOnline ? 'Online' : 'Offline'} note="Connessione API"/></div>
          <section className="section"><div className="section-head"><div><h2>Recent investigations</h2><p>Monitora e gestisci le attività più recenti.</p></div><div className="section-tools"><div className="search"><Search size={16}/><input placeholder="Cerca indagine..." value={query} onChange={e => setQuery(e.target.value)}/></div><button className="filter">All status <ChevronDown size={14}/></button></div></div>
            <div className="table-wrap"><table><thead><tr><th>INVESTIGATION</th><th>STATUS</th><th>CREATED</th><th>REFERENCE</th></tr></thead><tbody>{filtered.map(c => <tr key={c.id}><td><div className="case-title"><span className="case-icon"><BriefcaseBusiness size={16}/></span><div><b>{c.title}</b><small>{c.description || 'Nessuna descrizione'}</small></div></div></td><td><span className={'status ' + c.status.toLowerCase().replace(' ', '-')}>{c.status}</span></td><td>{new Date(c.created_at).toLocaleDateString('it-IT')}</td><td><code>{c.id.slice(0, 8).toUpperCase()}</code></td></tr>)}{filtered.length === 0 && <tr><td colSpan={4} className="empty"><div className="empty-icon"><FolderKanban size={22}/></div><b>{cases.length ? 'Nessun risultato' : 'Nessuna indagine ancora'}</b><p>{cases.length ? 'Prova a modificare la ricerca.' : 'Crea la tua prima indagine per iniziare a organizzare il lavoro.'}</p>{!cases.length && <button className="primary small-primary" onClick={() => setModal(true)}><Plus size={15}/> Crea indagine</button>}</td></tr>}</tbody></table></div>
          </section>
          <section className="bottom-grid"><div className="panel"><div className="panel-head"><div><h3>Quick access</h3><p>Strumenti del workspace</p></div><span className="subtle">MOSAIC MODULES</span></div><div className="quick-grid"><button className="quick" onClick={() => setView('Evidence vault')}><span><Archive/></span><div><b>Evidence vault</b><small>Reperti e hash di integrità</small></div><Upload size={14}/></button><Quick icon={<Activity/>} title="Knowledge graph" text="Relazioni tra entità"/><Quick icon={<BookOpen/>} title="Research library" text="Fonti e appunti"/><Quick icon={<Users/>} title="Organizations" text="Team e collaboratori"/></div></div><div className="panel activity-panel"><div className="panel-head"><div><h3>System overview</h3><p>Stato dei componenti</p></div><span className="live"><i/> LIVE</span></div><div className="system-row"><span><Activity size={16}/> API service</span><b className={apiOnline ? 'good' : 'muted'}>{apiOnline ? 'Operational' : 'Unavailable'}</b></div><div className="system-row"><span><Archive size={16}/> Database</span><b className="muted">Local SQLite</b></div><div className="system-row"><span><ShieldCheck size={16}/> Security mode</span><b className="muted">MVP / Development</b></div><div className="system-foot"><LockKeyhole size={14}/> Do not store sensitive production data.</div></div></section>
        </>}
        <footer>© 2026 MOSAIC by Cyber Aware <span>Modular OSINT & Security Analysis Workspace</span></footer>
      </div>
    </main>
    {modal && <div className="overlay" onClick={() => setModal(false)}><form className="modal" onSubmit={createCase} onClick={e => e.stopPropagation()}><div className="modal-head"><div><span className="eyebrow">WORKSPACE / INVESTIGATIONS</span><h2>Nuova indagine</h2></div><button type="button" className="icon-btn" onClick={() => setModal(false)}><X size={18}/></button></div><label>Titolo</label><input required minLength={2} maxLength={180} value={title} onChange={e => setTitle(e.target.value)} placeholder="Es. Analisi infrastruttura..."/><label>Descrizione</label><textarea maxLength={5000} value={description} onChange={e => setDescription(e.target.value)} placeholder="Obiettivo e contesto dell'indagine..." rows={4}/><div className="modal-actions"><button type="button" className="filter" onClick={() => setModal(false)}>Annulla</button><button className="primary" type="submit"><Plus size={16}/> Crea indagine</button></div></form></div>}
  </div>
}

function Stat({ icon, label, value, note }: any) { return <div className="stat"><div className="stat-top"><span className="stat-icon">{icon}</span><span className="stat-note">{note}</span></div><div className="stat-value">{value}</div><div className="stat-label">{label}</div></div> }
function Quick({ icon, title, text }: any) { return <button className="quick"><span>{icon}</span><div><b>{title}</b><small>{text}</small></div><Upload size={14}/></button> }
