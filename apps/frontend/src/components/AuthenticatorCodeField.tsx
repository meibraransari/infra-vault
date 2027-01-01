interface Props {
  id: string;
  value: string;
  onChange: (code: string) => void;
  label?: string;
  autoFocus?: boolean;
}

/** The 6-digit code of an authenticator app. */
export default function AuthenticatorCodeField({
  id,
  value,
  onChange,
  label = '6-Digit Authenticator Code',
  autoFocus,
}: Props) {
  return (
    <div className="form-group" style={{ marginBottom: 0 }}>
      <label className="form-label" htmlFor={id}>{label}</label>
      <input
        id={id}
        type="text"
        inputMode="numeric"
        autoComplete="one-time-code"
        pattern="\d{6}"
        maxLength={6}
        className="form-input"
        placeholder="123456"
        value={value}
        onChange={e => onChange(e.target.value)}
        style={{ fontFamily: 'var(--font-mono)', letterSpacing: '0.18em' }}
        autoFocus={autoFocus}
        required
      />
    </div>
  );
}
