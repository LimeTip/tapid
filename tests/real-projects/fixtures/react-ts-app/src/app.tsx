import * as React from 'react';
import { StaticRouter } from 'react-router-dom/server';
import { Link, Route, Routes } from 'react-router-dom';
import { renderToString } from 'react-dom/server';

export function App(): React.ReactElement {
  const [count] = React.useState<number>(1);
  return (
    <main>
      <nav><Link to="/about">about</Link></nav>
      <Routes>
        <Route path="/" element={<h1>home {count}</h1>} />
        <Route path="/about" element={<h1>TAPID_REAL_PROJECT_ACCEPTANCE_V1</h1>} />
      </Routes>
    </main>
  );
}

export function render(url: string): string {
  return renderToString(<StaticRouter location={url}><App /></StaticRouter>);
}
