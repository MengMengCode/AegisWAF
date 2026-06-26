import * as React from 'react';

export default function Logo(props: React.SVGProps<SVGSVGElement>) {
	return (
		<svg
			viewBox="0 0 1024 1024"
			version="1.1"
			xmlns="http://www.w3.org/2000/svg"
			aria-hidden="true"
			{...props}
		>
			<path
				d="M512 0l438.857143 256v512L512 1024l-438.857143-256v-512L512 0z m0 89.526857L146.285714 302.884571v418.157715l365.714286 213.284571 365.714286-213.357714V302.957714L512 89.526857z m237.860571 244.443429l36.278858 63.488L548.571429 533.211429V804.571429h-73.142858V533.138286L237.860571 397.458286l36.278858-63.488L512 469.796571l237.860571-135.826285z"
				fill="currentColor"
			/>
		</svg>
	);
}

