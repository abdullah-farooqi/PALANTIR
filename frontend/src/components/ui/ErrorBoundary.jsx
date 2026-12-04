import React from 'react';

export default class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { error: null, copied: false };
  }

  static getDerivedStateFromError(error) {
    return { error };
  }

  componentDidCatch(error, info) {
    // eslint-disable-next-line no-console
    console.error('PALANTIR UI crashed:', error, info);
  }

  copy = async () => {
    const { error } = this.state;
    try {
      await navigator.clipboard.writeText(`PALANTIR UI error\n${error?.message || error}\n${error?.stack || ''}\n${window.location.href}`);
      this.setState({ copied: true });
    } catch (err) {
      // clipboard blocked: the details are on screen
    }
  };

  render() {
    const { error, copied } = this.state;
    if (!error) return this.props.children;
    return (
      <div className="err-boundary">
        <section role="alert" className="ev-card err-panel bad screen">
          <h3 className="err-title">Something went wrong showing this page</h3>
          <div className="err-text">
            <p>The rest of PALANTIR and your data are not affected. Reloading usually fixes it. If it keeps happening, copy the details and report them.</p>
          </div>
          <details className="err-details">
            <summary>Technical details</summary>
            <pre>{String(error?.message || error)}{error?.stack ? `\n\n${error.stack}` : ''}</pre>
          </details>
          <div className="err-actions">
            <button type="button" className="btn sm primary" onClick={() => window.location.reload()}>Reload the page</button>
            <button type="button" className="btn sm" onClick={this.copy}>{copied ? 'Copied' : 'Copy details'}</button>
          </div>
        </section>
      </div>
    );
  }
}
