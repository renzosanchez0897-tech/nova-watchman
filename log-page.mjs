// The only code on the report page: search, filters, page by page, and the CSV file. report.mjs puts it on the page as
// text and allows exactly this code to run and nothing else, so it cannot use anything from outside the function.
export function logPage() {
  const $ = (id) => document.getElementById(id);
  const rows = [...document.querySelectorAll('#log tbody tr[data-type]')];
  const text = rows.map((row) => row.textContent.toLowerCase());
  const filters = ['search', 'event', 'from', 'to'].map($);
  let start = 0;

  function matching() {
    const [words, event, from, to] = filters.map((f) => f.value.trim().toLowerCase());
    return rows.filter((row, i) => (!words || text[i].includes(words)) && (!event || row.dataset.type === event) && (!from || row.dataset.day >= from) && (!to || row.dataset.day <= to));
  }

  function show() {
    const found = matching();
    const size = Number($('size').value);
    if (start >= found.length) start = 0;
    const shown = new Set(found.slice(start, start + size));
    for (const row of rows) row.hidden = !shown.has(row);
    $('count').textContent = `${found.length.toLocaleString('en-US')} ${found.length === 1 ? 'log' : 'logs'}`;
    $('range').textContent = found.length === 0 ? '0 of 0' : `${start + 1}-${start + shown.size} of ${found.length.toLocaleString('en-US')}`;
    $('none').hidden = found.length > 0;
    $('previous').disabled = start === 0;
    $('next').disabled = start + size >= found.length;
    $('csv').disabled = found.length === 0;
    $('clear').hidden = filters.every((f) => f.value === '');
  }

  function restart() {
    start = 0;
    show();
  }

  function move(by) {
    start = Math.max(0, start + by * Number($('size').value));
    show();
    $('log').scrollIntoView();
  }

  // A cell that starts with one of these signs would be run as a formula by Excel, so it gets a ' in front.
  const cell = (value) => `"${value.replace(/^\s*[=+\-@]/, "'$&").replaceAll('"', '""')}"`;

  function download() {
    const lines = [...document.querySelectorAll('#log thead tr'), ...matching()].map((row) => [...row.cells].map((c) => cell(c.querySelector('time')?.dateTime ?? c.textContent.trim())).join(','));
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([`\uFEFF${lines.join('\r\n')}\r\n`], { type: 'text/csv' }));
    link.download = 'nova-watchman-log.csv';
    link.click();
    URL.revokeObjectURL(link.href);
  }

  for (const f of [...filters, $('size')]) f.addEventListener('input', restart);
  $('previous').addEventListener('click', () => move(-1));
  $('next').addEventListener('click', () => move(1));
  $('csv').addEventListener('click', download);
  $('refresh').addEventListener('click', () => location.reload());
  $('clear').addEventListener('click', () => {
    for (const f of filters) f.value = '';
    restart();
  });
  // A click on an address shows everything from that address.
  document.addEventListener('click', (event) => {
    const address = event.target.closest('[data-find]');
    if (!address) return;
    for (const f of filters) f.value = '';
    $('search').value = address.dataset.find;
    restart();
    $('log').scrollIntoView();
  });
  document.body.classList.add('ready');
  show();
}
