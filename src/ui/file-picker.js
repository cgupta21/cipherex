import { createSafeElement, formatByteSize } from '../security/guards.js';
import { createToolIcon } from './icons.js';

/** Shared presentation for local file inputs. Callers own validation and selected files. */
export function createFilePicker({
  id = 'file-picker',
  label,
  heading = 'Drag & drop your file',
  details,
  accept = null,
  multiple = false,
  compact = false,
  onFiles,
}) {
  const drop = createSafeElement('div', {
    className: `drop${compact ? ' drop-compact' : ''}`,
    attrs: { role: 'group', 'aria-labelledby': `${id}-heading` },
  });
  const input = createSafeElement('input', {
    className: 'sr-only',
    attrs: {
      id,
      type: 'file',
      'aria-label': label,
      'aria-hidden': 'true',
      tabindex: '-1',
      multiple: multiple ? '' : null,
      accept,
    },
  });
  const title = createSafeElement('strong', {
    className: 'file-picker-heading',
    text: heading,
    attrs: { id: `${id}-heading` },
  });
  const description = createSafeElement('small', {
    className: 'file-picker-details',
    text: details,
    attrs: { id: `${id}-details` },
  });
  const browse = createSafeElement('button', {
    className: 'primary file-browse',
    text: 'Browse Files',
    attrs: {
      type: 'button',
      'aria-label': `Browse Files — ${label}`,
      'aria-describedby': `${id}-details`,
    },
  });

  drop.append(createToolIcon('upload'), title, browse, description, input);
  browse.addEventListener('click', () => input.click());
  input.addEventListener('change', () => {
    // File references are kept by the workspace. Clearing the native selection
    // makes it possible to select the same file again after removal or an error.
    const files = Array.from(input.files ?? []);
    input.value = '';
    if (!input.disabled) onFiles(files);
  });
  drop.addEventListener('dragover', (event) => {
    event.preventDefault();
    if (!input.disabled) drop.classList.add('is-dragover');
  });
  drop.addEventListener('dragleave', (event) => {
    if (!drop.contains(event.relatedTarget)) drop.classList.remove('is-dragover');
  });
  drop.addEventListener('drop', (event) => {
    event.preventDefault();
    drop.classList.remove('is-dragover');
    if (!input.disabled && event.dataTransfer?.files) {
      onFiles(Array.from(event.dataTransfer.files));
    }
  });

  return {
    drop,
    input,
    browse,
    title,
    description,
    setSelected(hasFiles) {
      drop.classList.toggle('has-files', hasFiles);
      const action = hasFiles ? (input.multiple ? 'Add Files' : 'Replace File') : 'Browse Files';
      browse.textContent = action;
      browse.setAttribute('aria-label', `${action} — ${label}`);
    },
    clear() {
      if (input.disabled) return;
      input.value = '';
      onFiles([]);
      browse.focus();
    },
  };
}

export function describeFileLimits(limits) {
  const formats = limits.acceptExtensions?.map((ext) => ext.slice(1).toUpperCase()).join(', ');
  const size = formatByteSize(limits.maxFileSizeBytes);
  return `${formats || 'All file types'} · Up to ${size}${limits.maxFiles > 1 ? ' each' : ''}${limits.maxFiles > 1 ? ` · Max ${limits.maxFiles} files` : ''}`;
}

/** Build a selected-file row from already validated display metadata. */
export function createSelectedFileRow({ name, size, type, onRemove }) {
  const row = createSafeElement('li', { className: 'selected-file' });
  const info = createSafeElement('span', { className: 'selected-file-info' });
  info.append(
    createSafeElement('span', { className: 'selected-file-name', text: name }),
    createSafeElement('small', {
      className: 'selected-file-meta',
      text: `${formatByteSize(size)}${type ? ` · ${type}` : ''}`,
    })
  );
  row.append(createToolIcon('doc'), info);
  if (onRemove) {
    const remove = createSafeElement('button', {
      className: 'secondary file-remove',
      text: 'Remove',
      attrs: { type: 'button', 'aria-label': `Remove ${name}` },
    });
    remove.addEventListener('click', onRemove);
    row.appendChild(remove);
  }
  return row;
}
