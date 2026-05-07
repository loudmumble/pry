import { Allotment } from 'allotment'
import 'allotment/dist/style.css'
import React from 'react'

interface Props {
  children: [React.ReactNode, React.ReactNode]
  vertical?: boolean
  direction?: 'vertical' | 'horizontal'
  minSize?: number
  defaultSizes?: [number, number]
}

export function SplitPane({ children, vertical = false, direction, minSize = 100, defaultSizes }: Props) {
  const isVertical = direction ? direction === 'vertical' : vertical
  const validChildren = React.Children.toArray(children).filter(child => React.isValidElement(child))
  
  if (validChildren.length < 2) {
    return <div className="h-full w-full">{validChildren}</div>
  }

  return (
    <div className="h-full w-full overflow-hidden flex">
      <Allotment 
        key={isVertical ? 'v' : 'h'} 
        vertical={isVertical} 
        defaultSizes={defaultSizes}
      >
        <Allotment.Pane minSize={minSize}>
          <div className="h-full w-full overflow-hidden">
            {validChildren[0]}
          </div>
        </Allotment.Pane>
        <Allotment.Pane minSize={minSize}>
          <div className="h-full w-full overflow-hidden">
            {validChildren[1]}
          </div>
        </Allotment.Pane>
      </Allotment>
    </div>
  )
}
