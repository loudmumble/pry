// @vitest-environment jsdom
import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { ToolSidebar } from './ToolSidebar'

describe('ToolSidebar', () => {
  it('renders Project tool and supports vertical scrolling so bottom tools stay accessible', () => {
    const onSelect = vi.fn()
    const { container } = render(<ToolSidebar activeTool="dashboard" onSelect={onSelect} />)

    const projectBtn = screen.getByTitle('Project')
    expect(projectBtn).toBeTruthy()
    fireEvent.click(projectBtn)
    expect(onSelect).toHaveBeenCalledWith('project')

    const sidebar = container.firstElementChild as HTMLElement
    expect(sidebar.className).toContain('overflow-y-auto')
  })
})
