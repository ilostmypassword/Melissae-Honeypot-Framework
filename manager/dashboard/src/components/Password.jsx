import { mqlTerm } from '../utils'

export function passwordText(value) {
  if (value === '') return '(empty)'
  return value === value.trim() ? value : `"${value}"`
}

export default function Password({ value }) {
  if (typeof value !== 'string') return null
  return <span title={value} className={value === '' ? 'italic text-text-muted' : 'whitespace-pre'}>{passwordText(value)}</span>
}

export function LoginPair({ user, password }) {
  return (
    <>
      {user || <span className="italic text-text-muted">(no username)</span>}
      <span className="text-text-muted"> / </span>
      <Password value={password} />
    </>
  )
}

export const isSearchable = value => mqlTerm('password', value) !== 'password:'

export function loginTerm({ user, password }) {
  return [user && mqlTerm('user', user), isSearchable(password) && mqlTerm('password', password)]
    .filter(term => term && !term.endsWith(':')).join(' AND ')
}

export function loginItem(login) {
  return { ...login, key: JSON.stringify([login.user, login.password]), searchable: loginTerm(login) !== '' }
}
