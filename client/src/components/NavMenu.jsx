import { NavLink } from 'react-router-dom';

export function NavMenu({ items, ariaLabel, compact = false }) {
  return (
    <nav className={compact ? 'pro-nav pro-nav--compact' : 'pro-nav'} aria-label={ariaLabel}>
      {items.map((item) => (
        <NavLink
          key={item.to}
          to={item.to}
          className={({ isActive }) => (isActive ? 'active' : '')}
        >
          {item.icon}
          <span>{item.label}</span>
        </NavLink>
      ))}
    </nav>
  );
}
