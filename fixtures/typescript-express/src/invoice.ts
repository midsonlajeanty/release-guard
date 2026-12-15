import { ledgerLine } from "./ledger";

export function describeInvoice(id: number): string {
  return id > 0 ? `invoice ${id}` : ledgerLine(-id);
}
