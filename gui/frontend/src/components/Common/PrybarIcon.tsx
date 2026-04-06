import { useId } from 'react'

interface PrybarIconProps {
  size?: number
  className?: string
}

export function PrybarIcon({ size = 18, className }: PrybarIconProps) {
  const uid = useId().replace(/:/g, '')
  const gradId = `pryGrad${uid}`

  return (
    <svg width={size} height={size} viewBox="32 32 960 960" className={className}>
      <defs>
        <linearGradient id={gradId} x1="0%" y1="100%" x2="100%" y2="0%">
          <stop offset="0%" stopColor="#c4440f" />
          <stop offset="40%" stopColor="#e8612c" />
          <stop offset="100%" stopColor="#ff7a42" />
        </linearGradient>
      </defs>
      {/* < > angle brackets framing the prybar */}
      <g opacity="0.55">
        <text x="80" y="640" fontFamily="'Courier New', Courier, monospace" fontSize="380" fontWeight="bold" fill={`url(#${gradId})`} letterSpacing="-10">&lt;</text>
        <text x="720" y="640" fontFamily="'Courier New', Courier, monospace" fontSize="380" fontWeight="bold" fill={`url(#${gradId})`} letterSpacing="-10">&gt;</text>
      </g>
      {/* Main shaft */}
      <path d="M240 780 L600 340 L680 340 L320 780Z" fill={`url(#${gradId})`} />
      {/* Chisel/wedge end */}
      <path d="M240 780 L320 780 L340 800 Q330 830 300 840 L250 850 Q210 852 198 828 Q186 804 208 786Z" fill={`url(#${gradId})`} />
      {/* Upper prong */}
      <path d="M600 340 L680 340 L740 270 Q760 240 764 200 L764 170 Q764 138 742 132 Q720 126 710 148 L676 224 L628 310Z" fill={`url(#${gradId})`} />
      {/* Lower prong */}
      <path d="M640 340 L680 340 L760 376 Q796 392 826 386 L858 374 Q886 362 890 336 Q894 310 868 304 L822 308 L746 332 L680 340Z" fill={`url(#${gradId})`} />
      {/* Primary specular highlight */}
      <path d="M254 772 L612 348 L622 354 L264 778Z" fill="white" opacity="0.4" />
      {/* Secondary highlight */}
      <path d="M278 774 L636 354 L642 360 L284 780Z" fill="white" opacity="0.18" />
      {/* Claw highlight */}
      <path d="M612 346 L680 340 L682 344 L614 350Z" fill="white" opacity="0.25" />
    </svg>
  )
}
