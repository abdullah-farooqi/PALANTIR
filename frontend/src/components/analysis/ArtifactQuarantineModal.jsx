import { useState } from 'react';
import { AlertTriangle, Check, Copy, Download, ShieldAlert, X } from 'lucide-react';
import { formatBytes } from '../../lib/format';
import { useDialog } from '../../hooks/useDialog';

export default function ArtifactQuarantineModal({
  isOpen,
  onClose,
  artifact,
  downloadUrl,
  onDownloadStarted,
  onDownloadError,
}) {
  const [acknowledged, setAcknowledged] = useState(false);
  const [copiedSha, setCopiedSha] = useState(false);
  const [isDownloading, setIsDownloading] = useState(false);

  const dialogRef = useDialog(Boolean(isOpen && artifact), () => { if (!isDownloading) onClose(); });

  if (!isOpen || !artifact) return null;

  const sha256 = artifact.sha256 || '—';
  const md5 = artifact.md5 || '—';
  const fileName = artifact.filename || `artifact_${artifact.id}.bin`;
  const sizeFormatted = formatBytes(artifact.size_bytes ?? 0);
  const contentType = artifact.detected_type || artifact.content_type || 'unknown type';
  const sourceUri = artifact.source_uri || artifact.metadata?.uri || 'source not recorded';

  const handleCopySha = () => {
    navigator.clipboard.writeText(sha256);
    setCopiedSha(true);
    setTimeout(() => setCopiedSha(false), 2000);
  };

  const handleDownload = async () => {
    if (!acknowledged || isDownloading) return;
    setIsDownloading(true);

    try {
      const response = await fetch(downloadUrl, { credentials: 'include' });
      if (response.status === 410) {
        throw new Error('This artifact has expired');
      }
      if (!response.ok) {
        throw new Error(`Download failed with status ${response.status}`);
      }

      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = fileName;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      a.remove();

      onDownloadStarted?.({ fileName, sizeFormatted });
      onClose();
    } catch (err) {
      onDownloadError?.(err.message || 'Artifact no longer available');
      onClose();
    } finally {
      setIsDownloading(false);
    }
  };

  return (
    <div
      className="analysis-confirm-backdrop"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !isDownloading) onClose();
      }}
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 1000,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        background: 'rgba(0, 0, 0, 0.78)',
        backdropFilter: 'blur(3px)',
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="artifact-modal-title"
        style={{
          width: 'min(100%, 540px)',
          background: '#212121',
          border: '1px solid #3C3C3C',
          borderRadius: 8,
          boxShadow: '0 20px 48px rgba(0,0,0,0.65)',
          padding: 24,
          display: 'flex',
          flexDirection: 'column',
          gap: 16,
          color: '#FFFFFF',
          fontFamily: "'Space Grotesk', sans-serif",
        }}
      >
        {/* Header */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', borderBottom: '1px solid #3C3C3C', paddingBottom: 14 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <div style={{ width: 32, height: 32, borderRadius: 6, background: '#2C1517', display: 'flex', alignItems: 'center', justifyContent: 'center', border: '1px solid #57383A', color: '#FF5252' }}>
              <ShieldAlert size={18} />
            </div>
            <div>
              <div style={{ fontSize: 12, fontFamily: "'JetBrains Mono', monospace", color: '#FF5252', }}>
                Hazard Artifact Quarantine · Frame 02
              </div>
              <h2 id="artifact-modal-title" style={{ margin: 0, fontSize: 16, fontWeight: 600, color: '#FFFFFF' }}>
                Download extracted artifact
              </h2>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={isDownloading}
            style={{ background: 'transparent', border: 0, color: '#B5B5B5', cursor: 'pointer', padding: 4 }}
            aria-label="Close dialog"
          >
            <X size={18} />
          </button>
        </div>

        {/* Body */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {/* Quarantine Warning Banner */}
          <div
            style={{
              border: '1px solid #4D4D4D',
              background: '#12110D',
              borderRadius: 6,
              padding: 12,
              display: 'flex',
              alignItems: 'flex-start',
              gap: 10,
              fontSize: 12,
              lineHeight: 1.45,
            }}
          >
            <AlertTriangle size={18} style={{ color: '#FF5252', flexShrink: 0, marginTop: 1 }} />
            <div>
              <span style={{ fontWeight: 600, display: 'block', marginBottom: 2, color: '#FFFFFF' }}>
                Quarantine Warning
              </span>
              This file was extracted from captured network traffic and may be malicious. Do not open it on a production machine or without sandbox isolation.
            </div>
          </div>

          {/* Artifact Details Grid */}
          <div
            style={{
              background: '#12110D',
              border: '1px solid #3C3C3C',
              borderRadius: 6,
              padding: 12,
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
              fontFamily: "'JetBrains Mono', monospace",
              fontSize: 12,
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid #212121', paddingBottom: 6 }}>
              <span style={{ color: '#B5B5B5', fontSize: 12 }}>File Name</span>
              <span style={{ color: '#FFFFFF', fontWeight: 600 }}>
                {fileName} <span style={{ color: '#B5B5B5', fontWeight: 400, fontSize: 12 }}>({contentType} · {sizeFormatted})</span>
              </span>
            </div>

            <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid #212121', paddingBottom: 6 }}>
              <span style={{ color: '#B5B5B5', fontSize: 12 }}>Source</span>
              <span style={{ color: '#FFFFFF', maxWidth: 300, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={sourceUri}>
                {sourceUri}
              </span>
            </div>

            {/* SHA-256 with copy button */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: 4, borderBottom: '1px solid #212121', paddingBottom: 6 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ color: '#B5B5B5', fontSize: 12 }}>SHA-256 Checksum</span>
                <button
                  type="button"
                  onClick={handleCopySha}
                  style={{
                    background: 'transparent',
                    border: 0,
                    color: '#2196F3',
                    fontSize: 12,
                    fontWeight: 600,
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: 4,
                  }}
                >
                  {copiedSha ? <Check size={12} /> : <Copy size={12} />}
                  <span>{copiedSha ? 'COPIED' : 'COPY HASH'}</span>
                </button>
              </div>
              <div style={{ background: '#212121', padding: '6px 8px', borderRadius: 4, border: '1px solid #3C3C3C', fontSize: 12, color: '#FFFFFF', wordBreak: 'break-all', userSelect: 'all' }}>
                {sha256}
              </div>
            </div>

            {/* MD5 */}
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ color: '#B5B5B5', fontSize: 12 }}>MD5</span>
              <span style={{ color: '#FFFFFF', userSelect: 'all' }}>{md5}</span>
            </div>
          </div>

          {/* Mandatory Checkbox */}
          <label
            style={{
              display: 'flex',
              alignItems: 'flex-start',
              gap: 10,
              padding: '8px 10px',
              borderRadius: 6,
              background: '#212121',
              border: acknowledged ? '1px solid #2196F3' : '1px solid #3C3C3C',
              cursor: 'pointer',
              userSelect: 'none',
              fontSize: 12,
              lineHeight: 1.4,
            }}
          >
            <input
              type="checkbox"
              checked={acknowledged}
              onChange={(e) => setAcknowledged(e.target.checked)}
              style={{ marginTop: 2, accentColor: '#2196F3', width: 16, height: 16, cursor: 'pointer' }}
            />
            <span style={{ color: '#FFFFFF' }}>
              I understand the risks and intend to inspect this artifact in an isolated analysis sandbox.
            </span>
          </label>
        </div>

        {/* Footer */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'flex-end', borderTop: '1px solid #3C3C3C', paddingTop: 16 }}>
          <div style={{ display: 'flex', gap: 10 }}>
            <button
              type="button"
              onClick={onClose}
              disabled={isDownloading}
              style={{
                padding: '8px 16px',
                borderRadius: 4,
                border: '1px solid #3C3C3C',
                background: '#212121',
                color: '#FFFFFF',
                cursor: 'pointer',
                fontSize: 12,
                fontFamily: "'Space Grotesk', sans-serif",
                fontWeight: 500,
              }}
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={handleDownload}
              disabled={!acknowledged || isDownloading}
              style={{
                padding: '8px 18px',
                borderRadius: 4,
                border: 'none',
                background: acknowledged ? '#2196F3' : '#272B20',
                color: acknowledged ? '#12110D' : '#B5B5B5',
                cursor: acknowledged ? (isDownloading ? 'wait' : 'pointer') : 'not-allowed',
                fontSize: 12,
                fontFamily: "'Space Grotesk', sans-serif",
                fontWeight: 600,
                display: 'flex',
                alignItems: 'center',
                gap: 6,
              }}
            >
              <Download size={15} />
              <span>{isDownloading ? 'Downloading…' : 'Download artifact'}</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
