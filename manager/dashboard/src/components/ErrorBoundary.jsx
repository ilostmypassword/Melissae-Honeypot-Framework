import { Component } from 'react'

export default class ErrorBoundary extends Component {
  state = { error: null }

  static getDerivedStateFromError(error) {
    return { error }
  }

  componentDidUpdate(prev) {
    if (this.state.error && prev.resetKey !== this.props.resetKey) this.setState({ error: null })
  }

  render() {
    if (!this.state.error) return this.props.children
    return (
      <div role="alert" className="glass-card p-8 text-center space-y-3">
        <div className="text-sm font-semibold text-text-primary">{this.props.title || 'This page could not be displayed'}</div>
        <p className="text-xs text-text-muted font-mono break-all">{String(this.state.error?.message || this.state.error)}</p>
        <button onClick={() => this.setState({ error: null })} className="btn">Try again</button>
      </div>
    )
  }
}
