/*
 * From Uiverse.io by liyaxu123 - https://uiverse.io/liyaxu123/warm-eel-62
 * MIT License, Copyright (c) liyaxu123 (????)
 */

import '../styles/waveInput.css';

export function WaveInput({
  id,
  label,
  visualLabel,
  value,
  onChange,
  type = 'text',
  leadingIcon = null,
  wrapperClassName = '',
  ...inputProps
}) {
  const displayText = visualLabel ?? label;
  const isFilled = Boolean(value && String(value).length > 0);

  return (
    <div
      className={`tv-wave-field ${leadingIcon ? 'tv-wave-field--with-icon' : ''} ${wrapperClassName}`.trim()}
    >
      {leadingIcon && (
        <span className="tv-wave-icon" aria-hidden="true">
          {leadingIcon}
        </span>
      )}
      <label htmlFor={id} className="sr-only">
        {label}
      </label>
      <input
        id={id}
        type={type}
        className="tv-wave-input"
        value={value}
        onChange={onChange}
        data-filled={isFilled ? 'true' : 'false'}
        {...inputProps}
      />
      <span className="tv-wave-label" aria-hidden="true">
        <span className="tv-wave-chars">
          {Array.from(displayText).map((char, idx) => (
            <span
              key={idx}
              className="tv-wave-char"
              style={{ transitionDelay: `${Math.min(idx, 18) * 50}ms` }}
            >
              {char === ' ' ? '\u00A0' : char}
            </span>
          ))}
        </span>
      </span>
    </div>
  );
}
