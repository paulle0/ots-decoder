// Page wiring: pick a file, decode it, render the result.

(function () {

const dropEl = document.getElementById('drop');
const fileEl = document.getElementById('file');
const resultEl = document.getElementById('result');

const MAX_SIZE = 4 << 20; // same 4 MiB ceiling as the CLI

// --- small DOM helpers -----------------------------------------------------

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

/// Build a <dl> from [label, value, extraClass] triples.
function fields(rows) {
  const dl = el('dl', 'fields');
  for (const [label, value, cls] of rows) {
    dl.appendChild(el('dt', null, label));
    dl.appendChild(el('dd', cls || null, value));
  }
  return dl;
}

function card(title, tagText, tagClass, rows) {
  const box = el('div', 'card');
  const head = el('div', 'card-head');
  head.appendChild(el('h3', 'card-title', title));
  if (tagText) head.appendChild(el('span', 'tag ' + tagClass, tagText));
  box.appendChild(head);
  box.appendChild(fields(rows));
  return box;
}

function verdict(kind, heading, detail) {
  const box = el('div', 'verdict ' + kind);
  box.appendChild(el('span', 'verdict-dot'));
  const body = el('div', 'verdict-text');
  body.appendChild(el('h2', null, heading));
  if (detail) body.appendChild(el('p', null, detail));
  box.appendChild(body);
  return box;
}

// --- rendering -------------------------------------------------------------

function render(name, proof) {
  resultEl.replaceChildren();
  resultEl.appendChild(el('p', 'filename', name));

  const attestations = proof.events.filter((e) => e.type === 'attestation');
  const pendings = proof.events.filter((e) => e.type === 'pending');
  const unknowns = proof.events.filter((e) => e.type === 'unknown');

  // Headline: the confirmation itself.
  if (attestations.length > 0) {
    // The earliest block is the one that actually establishes the timestamp.
    const earliest = attestations.reduce(
      (a, b) => (BigInt(b.height) < BigInt(a.height) ? b : a));
    const extra = attestations.length > 1
      ? ` (${attestations.length} attestations in total)`
      : '';
    resultEl.appendChild(verdict(
      'ok',
      `Confirmed in ${earliest.chain} block ${earliest.height}`,
      `This file existed no later than that block${extra}.`));
  } else if (pendings.length > 0) {
    resultEl.appendChild(verdict(
      'wait',
      'Pending confirmation',
      'The proof has been submitted to a calendar but is not in a block yet. ' +
      'Upgrade it with an OpenTimestamps client once the calendar has anchored it.'));
  } else if (unknowns.length > 0) {
    resultEl.appendChild(verdict(
      'wait',
      'No recognised attestation',
      'The proof is only attested by a notary this decoder does not know about, ' +
      'so no blockchain confirmation can be shown.'));
  } else {
    resultEl.appendChild(verdict(
      'wait',
      'No attestation found',
      'The proof is well formed but commits to nothing.'));
  }

  // The proof's own header.
  resultEl.appendChild(card('Proof', null, null, [
    ['version', proof.version],
    ['file digest', proof.fileDigest],
    ['digest type', proof.fileOp, 'plain'],
  ]));

  // Each attestation, in the order the proof lists them.
  for (const a of attestations) {
    const rows = [
      ['block height', a.height],
      ['merkle root', a.merkleRoot],
    ];
    if (a.txid !== null) {
      rows.push(['transaction id', a.txid]);
      rows.push(['raw tx size', a.rawTxSize + ' bytes', 'plain']);
      rows.push(a.opReturn !== null
        ? ['OP_RETURN commit', a.opReturn]
        : ['OP_RETURN commit', 'none (legacy P2PKH-style commitment)', 'plain none']);
    } else {
      rows.push(['transaction id', 'not recoverable from this proof', 'plain none']);
    }
    resultEl.appendChild(card(a.chain + ' attestation', 'confirmed', 'ok', rows));
  }

  for (const p of pendings) {
    resultEl.appendChild(card('Pending attestation', 'not in a block yet', 'wait', [
      ['calendar', p.calendar],
    ]));
  }

  for (const u of unknowns) {
    resultEl.appendChild(card('Unknown attestation', 'unrecognised', 'bad', [
      ['type tag', u.tag],
      ['notary', 'not recognised by this decoder', 'plain none'],
    ]));
  }
}

function renderError(name, message) {
  resultEl.replaceChildren();
  resultEl.appendChild(el('p', 'filename', name));
  resultEl.appendChild(verdict('bad', 'Could not decode this file', message));
}

// --- input handling --------------------------------------------------------

function handleFile(file) {
  if (!file) return;

  if (file.size > MAX_SIZE) {
    renderError(file.name, 'The file is larger than 4 MiB, which is far beyond any real proof.');
    return;
  }

  const reader = new FileReader();
  reader.onerror = () => renderError(file.name, 'The file could not be read.');
  reader.onload = () => {
    try {
      render(file.name, Ots.decode(new Uint8Array(reader.result)));
    } catch (err) {
      renderError(file.name, err instanceof Ots.OtsError
        ? err.message
        : 'Unexpected error: ' + err.message);
    }
  };
  reader.readAsArrayBuffer(file);
}

fileEl.addEventListener('change', () => {
  handleFile(fileEl.files[0]);
  fileEl.value = ''; // so picking the same file again re-runs the decode
});

['dragenter', 'dragover'].forEach((type) => {
  dropEl.addEventListener(type, (e) => {
    e.preventDefault();
    dropEl.classList.add('is-over');
  });
});

['dragleave', 'drop'].forEach((type) => {
  dropEl.addEventListener(type, (e) => {
    e.preventDefault();
    dropEl.classList.remove('is-over');
  });
});

dropEl.addEventListener('drop', (e) => {
  handleFile(e.dataTransfer.files[0]);
});

// Dropping anywhere else on the page should not make the browser navigate.
window.addEventListener('dragover', (e) => e.preventDefault());
window.addEventListener('drop', (e) => e.preventDefault());

})();
