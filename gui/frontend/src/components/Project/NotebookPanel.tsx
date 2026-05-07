import { useState, useEffect, useCallback } from 'react'
import clsx from 'clsx'
import { FileText, Plus, Trash2, Save, Search, Tag, X, Link, Clock } from 'lucide-react'
import { useNotebookStore, type NotebookNote } from '../../store/notebookStore'
import { useToastStore } from '../../store/toastStore'

function formatDate(ts: string): string {
  if (!ts) return '—'
  try {
    return new Date(ts).toLocaleString()
  } catch {
    return ts
  }
}

export function NotebookPanel() {
  const { notes, selectedNote, filterTag, loadNotes, selectNote, createNote, updateNote, deleteNote, searchNotes, setFilterTag } = useNotebookStore()
  const toast = useToastStore((s) => s.addToast)
  const [search, setSearch] = useState('')
  const [editing, setEditing] = useState(false)
  const [form, setForm] = useState({ title: '', content: '', tags: '', findingRef: '', requestRef: '' })

  useEffect(() => { loadNotes() }, [loadNotes])

  const handleSearch = useCallback(async () => {
    if (search.trim()) {
      await searchNotes(search.trim())
    } else {
      await loadNotes()
    }
  }, [search, searchNotes, loadNotes])

  useEffect(() => {
    const t = setTimeout(handleSearch, 300)
    return () => clearTimeout(t)
  }, [search, handleSearch])

  const handleCreate = async () => {
    if (!form.title.trim()) { toast('Title required', 'warn'); return }
    const tags = form.tags.split(',').map(t => t.trim()).filter(Boolean)
    await createNote(form.title.trim(), form.content, tags, form.findingRef, form.requestRef)
    toast('Note created', 'success')
    setEditing(false)
    setForm({ title: '', content: '', tags: '', findingRef: '', requestRef: '' })
  }

  const handleUpdate = async () => {
    if (!selectedNote) return
    const tags = form.tags.split(',').map(t => t.trim()).filter(Boolean)
    await updateNote(selectedNote.id, {
      title: form.title.trim(),
      content: form.content,
      tags,
      finding_ref: form.findingRef,
      request_ref: form.requestRef,
    })
    toast('Note updated', 'success')
    setEditing(false)
  }

  const handleDelete = async (id: string) => {
    await deleteNote(id)
    toast('Note deleted', 'info')
  }

  const startEdit = (note?: NotebookNote) => {
    if (note) {
      selectNote(note)
      setForm({
        title: note.title,
        content: note.content,
        tags: (note.tags || []).join(', '),
        findingRef: note.finding_ref || '',
        requestRef: note.request_ref || '',
      })
    } else {
      setForm({ title: '', content: '', tags: '', findingRef: '', requestRef: '' })
    }
    setEditing(true)
  }

  const allTags = [...new Set(notes.flatMap(n => n.tags || []))]

  return (
    <div className="flex h-full">
      <div className="w-64 border-r border-burp-border flex flex-col shrink-0">
        <div className="flex items-center gap-1 px-2 py-1.5 border-b border-burp-border bg-burp-panel">
          <button onClick={() => startEdit()} className="burp-btn p-1" title="New Note"><Plus size={12} /></button>
          <div className="relative flex-1">
            <Search size={10} className="absolute left-1.5 top-1/2 -translate-y-1/2 text-burp-text-muted" />
            <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search..." className="burp-input text-[10px] w-full pl-5 py-0.5" />
          </div>
        </div>
        {allTags.length > 0 && (
          <div className="flex flex-wrap gap-1 px-2 py-1 border-b border-burp-border bg-burp-sidebar">
            <button onClick={() => setFilterTag('')} className={clsx('text-[9px] px-1.5 py-0.5 rounded', !filterTag ? 'bg-burp-accent text-white' : 'bg-burp-bg text-burp-text-muted')}>All</button>
            {allTags.slice(0, 8).map(tag => (
              <button key={tag} onClick={() => setFilterTag(tag)} className={clsx('text-[9px] px-1.5 py-0.5 rounded', filterTag === tag ? 'bg-burp-accent text-white' : 'bg-burp-bg text-burp-text-muted')}>{tag}</button>
            ))}
          </div>
        )}
        <div className="flex-1 overflow-y-auto">
          {notes.map(note => (
            <div key={note.id} onClick={() => { selectNote(note); setEditing(false) }} className={clsx(
              'px-2 py-1.5 border-b border-burp-border cursor-pointer hover:bg-burp-panel text-xs',
              selectedNote?.id === note.id && 'bg-burp-panel'
            )}>
              <div className="flex items-center gap-1">
                <FileText size={10} className="text-burp-accent shrink-0" />
                <span className="text-burp-text-bright font-medium truncate">{note.title || 'Untitled'}</span>
              </div>
              <div className="flex items-center gap-1 mt-0.5 text-[9px] text-burp-text-muted">
                <Clock size={8} />
                <span>{formatDate(note.updated_at)}</span>
                {(note.tags || []).slice(0, 2).map(tag => (
                  <span key={tag} className="px-1 rounded bg-burp-sidebar">{tag}</span>
                ))}
              </div>
            </div>
          ))}
          {notes.length === 0 && <div className="p-3 text-center text-xs text-burp-text-muted">No notes</div>}
        </div>
      </div>

      <div className="flex-1 flex flex-col min-w-0">
        {editing ? (
          <div className="flex flex-col h-full p-3 space-y-2">
            <input value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} placeholder="Note title..." className="burp-input text-sm font-semibold" />
            <input value={form.tags} onChange={(e) => setForm({ ...form, tags: e.target.value })} placeholder="Tags (comma-separated)..." className="burp-input text-xs" />
            <div className="flex gap-2 text-[10px]">
              <input value={form.findingRef} onChange={(e) => setForm({ ...form, findingRef: e.target.value })} placeholder="Finding ref ID..." className="burp-input flex-1" />
              <input value={form.requestRef} onChange={(e) => setForm({ ...form, requestRef: e.target.value })} placeholder="Request ref ID..." className="burp-input flex-1" />
            </div>
            <textarea value={form.content} onChange={(e) => setForm({ ...form, content: e.target.value })} placeholder="Markdown content..." className="burp-input flex-1 font-mono text-xs resize-none" />
            <div className="flex gap-2">
              <button onClick={() => setEditing(false)} className="burp-btn text-xs py-1">Cancel</button>
              <button onClick={selectedNote ? handleUpdate : handleCreate} className="burp-btn-accent text-xs py-1 flex items-center gap-1"><Save size={10} /> Save</button>
            </div>
          </div>
        ) : selectedNote ? (
          <div className="flex flex-col h-full">
            <div className="flex items-center justify-between px-3 py-2 border-b border-burp-border bg-burp-panel">
              <div>
                <h3 className="text-sm font-bold text-burp-text-bright">{selectedNote.title || 'Untitled'}</h3>
                <div className="flex items-center gap-2 text-[10px] text-burp-text-muted mt-0.5">
                  <Clock size={9} /> {formatDate(selectedNote.updated_at)}
                  {selectedNote.finding_ref && <span className="flex items-center gap-0.5"><Link size={9} /> Finding: {selectedNote.finding_ref}</span>}
                  {selectedNote.request_ref && <span className="flex items-center gap-0.5"><Link size={9} /> Request: {selectedNote.request_ref}</span>}
                </div>
              </div>
              <div className="flex gap-1">
                <button onClick={() => startEdit(selectedNote)} className="burp-btn text-[10px] py-0.5 px-2">Edit</button>
                <button onClick={() => handleDelete(selectedNote.id)} className="burp-btn text-[10px] py-0.5 px-2 text-red-400"><Trash2 size={10} /></button>
              </div>
            </div>
            {(selectedNote.tags || []).length > 0 && (
              <div className="flex flex-wrap gap-1 px-3 py-1 border-b border-burp-border">
                {selectedNote.tags.map(tag => (
                  <span key={tag} className="flex items-center gap-0.5 text-[9px] px-1.5 py-0.5 rounded bg-burp-accent/10 text-burp-accent border border-burp-accent/30">
                    <Tag size={8} /> {tag}
                  </span>
                ))}
              </div>
            )}
            <div className="flex-1 overflow-y-auto p-3 text-xs text-burp-text whitespace-pre-wrap font-mono leading-relaxed">
              {selectedNote.content || 'No content'}
            </div>
          </div>
        ) : (
          <div className="flex-1 flex items-center justify-center text-burp-text-muted">
            <div className="text-center">
              <FileText size={32} className="mx-auto mb-2 opacity-30" />
              <p className="text-sm">Select a note or create a new one</p>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
