// @vitest-environment jsdom
import { describe, it, expect, vi, afterEach } from 'vitest'
import { render, screen, fireEvent, cleanup } from '@testing-library/react'
import { ContextMenu, type ContextMenuItem } from './ContextMenu'

afterEach(cleanup)

describe('ContextMenu', () => {
  it('renders pure dividers as separators rather than clickable buttons', () => {
    const items: ContextMenuItem[] = [
      { label: 'Cut', action: vi.fn() },
      { label: '', action: () => {}, divider: true },
      { label: 'Copy', action: vi.fn() },
    ]
    render(<ContextMenu x={10} y={10} items={items} onClose={vi.fn()} />)

    expect(screen.getAllByRole('separator')).toHaveLength(1)
    expect(screen.getAllByRole('menuitem')).toHaveLength(2)
  })

  it('supports 3-level nested submenus and closes the whole menu on leaf click', () => {
    const onClose = vi.fn()
    const leafAction = vi.fn()

    const items: ContextMenuItem[] = [
      {
        label: 'Engagement Tools',
        action: () => {},
        children: [
          {
            label: 'Search History For',
            action: () => {},
            children: [
              { label: 'HTML Comments', action: leafAction },
              { label: 'Inline Scripts', action: vi.fn() },
            ],
          },
        ],
      },
    ]

    render(<ContextMenu x={20} y={20} items={items} onClose={onClose} />)

    // Hover level 1 → opens level 2
    fireEvent.mouseEnter(screen.getByText('Engagement Tools').closest('button')!)
    expect(screen.getByText('Search History For')).toBeTruthy()

    // Hover level 2 → opens level 3
    fireEvent.mouseEnter(screen.getByText('Search History For').closest('button')!)
    const leaf = screen.getByText('HTML Comments')
    expect(leaf).toBeTruthy()

    // Click level 3 leaf → fires action AND closes entire menu
    fireEvent.click(leaf)
    expect(leafAction).toHaveBeenCalledTimes(1)
    expect(onClose).toHaveBeenCalledTimes(1)
  })

  it('prevents mousedown default on menu buttons so focus is not stolen from editors', () => {
    const items: ContextMenuItem[] = [{ label: 'Paste', action: vi.fn() }]
    render(<ContextMenu x={10} y={10} items={items} onClose={vi.fn()} />)

    const btn = screen.getByRole('menuitem', { name: /Paste/i })
    const evt = new MouseEvent('mousedown', { bubbles: true, cancelable: true })
    btn.dispatchEvent(evt)
    expect(evt.defaultPrevented).toBe(true)
  })
})
