import { Info } from 'lucide-react';

// One calm notice for the detail tabs: what is missing from this capture, and (for trimmed history) how to avoid it.
// The Overview explains each in full.
export default function SnaplenTruncationBanner({ snaplen, isTruncated = false, limits = [], trim = null }) {
  const notes = [
    isTruncated && `Packets were cut short${snaplen ? ` (snaplen ${snaplen} bytes)` : ''}, so some contents and files are missing.`,
    ...limits.map((limit) => `${limit}.`),
    trim,
  ].filter(Boolean);
  if (!notes.length) return null;

  return (
    <div role="status" className="ev-notice">
      <Info size={16} aria-hidden="true" />
      <div>
        <strong>Some data is missing from this capture</strong>
        <ul>{notes.map((note) => <li key={note}>{note}</li>)}</ul>
        {trim && <p>Data after a gap is usually older traffic the host trimmed to save space. A shorter window, such as “Last 15 minutes”, avoids trimmed history. See Overview for details.</p>}
      </div>
    </div>
  );
}
