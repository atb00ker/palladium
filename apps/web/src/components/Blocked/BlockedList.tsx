import type { Blocked } from "@web/api";
import { BlockedRow } from "@web/components/Blocked/BlockedRow";
import type { FC } from "react";

type BlockedListProps = { items: Blocked[]; title: string };

export const BlockedList: FC<BlockedListProps> = ({ items, title }) => (
  <ul className="row-list" aria-label={`Blocked Actions of ${title}`}>
    {items.map((item) => (
      <BlockedRow key={`${item.profile} ${item.title}`} item={item} app={title} />
    ))}
  </ul>
);
