/*
 * From Uiverse.io by mymiamo - https://uiverse.io/mymiamo/yellow-rattlesnake-26
 * MIT License, Copyright (c) mymiamo (Eray Durupınar)
 */

import { NavLink } from 'react-router-dom';
import '../styles/navMenu.css';

export function NavMenu({ items, ariaLabel, compact = false }) {
  return (
    <nav
      className={compact ? 'tv-nav-menu tv-nav-menu--compact' : 'tv-nav-menu'}
      aria-label={ariaLabel}
    >
      {items.map((item) => (
        <NavLink key={item.to} to={item.to}>
          {item.icon}
          <span>{item.label}</span>
        </NavLink>
      ))}
    </nav>
  );
}
