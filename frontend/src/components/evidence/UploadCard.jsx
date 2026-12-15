import { useRef, useState } from 'react';
import { api } from '../../api';
import { formatBytes } from '../../lib/format';
import { uploadProblem } from '../../lib/uploads';

// Drop captures taken elsewhere onto this host. They are checked, stored and analysed like the ones its collector sends.
export default function UploadCard({ host, limitMb, onUploaded }) {
  const [rows, setRows] = useState([]);
  const [over, setOver] = useState(false);
  const input = useRef(null);
  const patch = (id, change) => setRows((all) => all.map((r) => (r.id === id ? { ...r, ...change } : r)));

  async function send(files) {
    const queued = files.map((file, n) => ({ id: `${Date.now()}-${n}`, file, progress: 0, problem: uploadProblem(file, limitMb), done: false }));
    setRows((all) => [...queued, ...all].slice(0, 8));
    for (const row of queued) { // one at a time, so the first file is not slowed by the rest
      if (row.problem) continue;
      try {
        await api.uploadHostCapture(host.id, row.file, (progress) => patch(row.id, { progress }));
        patch(row.id, { progress: 1, done: true });
        onUploaded();
      } catch (err) {
        patch(row.id, { problem: err.message || 'The upload failed.' });
      }
    }
  }
  const pick = (list) => { if (list.length) send(Array.from(list)); };

  return (
    <section className="ev-card" aria-labelledby="ev-upload-title">
      <header className="ev-card-head">
        <h3 id="ev-upload-title" className="ev-card-title">Upload a capture</h3>
        <span className="ev-dim" role="status">Ready for uploads: .pcap or .pcapng{limitMb ? `, up to ${limitMb} MB each` : ''}, not compressed</span>
      </header>
      <div
        className={`ev-drop${over ? ' over' : ''}`}
        role="button"
        tabIndex={0}
        aria-label={`Choose capture files to upload to ${host.hostname}`}
        onClick={() => input.current?.click()}
        onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.current?.click(); } }}
        onDragOver={(e) => { e.preventDefault(); setOver(true); }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => { e.preventDefault(); setOver(false); pick(e.dataTransfer.files); }}
      >
        Drop files here or click to choose. They are added to {host.hostname}.
        <input ref={input} type="file" multiple accept=".pcap,.pcapng,.cap" hidden onChange={(e) => { pick(e.target.files); e.target.value = ''; }} />
      </div>
      {rows.map((r) => (
        <div className="ev-upload-row" key={r.id}>
          <span className="ev-upload-name" title={r.file.name}>{r.file.name}</span>
          <span className="ev-dim">{formatBytes(r.file.size)}</span>
          {r.problem
            ? <span className="ev-note bad" role="alert" style={{ margin: 0 }}>{r.problem}</span>
            : <progress max="1" value={r.progress} aria-label={`Uploading ${r.file.name}`} className="ev-upload-bar" />}
          {r.done && <span className="ev-dim">Stored. Analysis queued.</span>}
        </div>
      ))}
    </section>
  );
}
