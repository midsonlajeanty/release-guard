import { describeInvoice } from "./invoice";

export function ledgerLine(id: number): string {
  return describeInvoice(id);
}
