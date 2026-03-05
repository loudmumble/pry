import { Allotment } from 'allotment'
import 'allotment/dist/style.css'
import React from 'react'

interface Props {
  children: [React.ReactNode, React.ReactNode]
  vertical?: boolean
  minSize?: number
  defaultSizes?: [number, number]
}

export function SplitPane({ children, vertical = false, minSize = 100, defaultSizes }: Props) {
  return (
    <Allotment vertical={vertical} defaultSizes={defaultSizes}>
      <Allotment.Pane minSize={minSize}>
        {children[0]}
      </Allotment.Pane>
      <Allotment.Pane minSize={minSize}>
        {children[1]}
      </Allotment.Pane>
    </Allotment>
  )
}
