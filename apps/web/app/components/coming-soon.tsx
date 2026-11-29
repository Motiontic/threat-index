import { EmptyState } from './ui';

/** The stub body of the software registry and My Stack pages. */
export function ComingSoon({ title }: { title: string }) {
  return (
    <div>
      <div className="page-head">
        <h1>{title}</h1>
      </div>
      <EmptyState title="Coming soon">
        <p>This part of MTI is not ready yet.</p>
      </EmptyState>
    </div>
  );
}
