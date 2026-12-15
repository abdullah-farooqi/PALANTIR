// What to tell a person before a file is sent. The server checks everything again, by content, not by name.
const COMPRESSED = /\.(gz|zst|zip|bz2|xz|7z|tgz)$/i;
const CAPTURE = /\.(pcap|pcapng|cap)$/i;

export function uploadProblem(file, limitMb) {
  if (COMPRESSED.test(file.name)) return 'Compressed files are not accepted. Extract it and upload the .pcap or .pcapng itself.';
  if (!CAPTURE.test(file.name)) return 'Only a .pcap or .pcapng capture can be uploaded.';
  if (file.size === 0) return 'The file is empty.';
  if (limitMb && file.size > limitMb * 1024 * 1024) return `The file is over the ${limitMb} MB limit.`;
  return '';
}
