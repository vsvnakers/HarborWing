const glyphs={
 home:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
 nodes:'M2 12h4m12 0h4M12 2v4m0 12v4M3 12a9 9 0 1 0 18 0 9 9 0 1 0-18 0M9 15l2-5 5-2-2 5z',
 subs:'M7 18H6a4 4 0 0 1-.5-8A7 7 0 0 1 19 9a4.6 4.6 0 0 1-1 9h-1M12 11v10m-3-3 3 3 3-3',
 connections:'M2 12h5l3-8 4 16 3-8h5',
 rules:'M4 6h5m4 0h7M4 18h9m4 0h3M4 12h1m4 0h11M9 4h4v4H9zM5 10h4v4H5zM13 16h4v4h-4z',
 logs:'M5 3h14v18H5zM9 8h6m-6 4h6m-6 4h4',
 settings:'M10 3h4l.8 2.4 2 .9 2.2-1 2 3.5-1.8 1.8v2.8l1.8 1.8-2 3.5-2.2-1-2 .9L14 21h-4l-.8-2.4-2-.9-2.2 1-2-3.5 1.8-1.8v-2.8L3 8.8l2-3.5 2.2 1 2-.9zM9 12a3 3 0 1 0 6 0 3 3 0 1 0-6 0',
 book:'M12 6C9 4 6 4 2 5v14c4-1 7-1 10 1 3-2 6-2 10-1V5c-4-1-7-1-10 1v14',
 moon:'M20 15A9 9 0 0 1 9 4a9 9 0 1 0 11 11Z',
 sun:'M7 12a5 5 0 1 0 10 0 5 5 0 1 0-10 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1',
 tray:'M4 5v15h16V5M12 3v12m-4-4 4 4 4-4',
 power:'M12 2v9m-6-6a9 9 0 1 0 12 0',
 change:'M3 8h17l-4-4M21 16H4l4 4',
 copy:'M9 9h11v12H9zM15 6V3H4v12h2',
 up:'M12 20V4m-6 6 6-6 6 6',down:'M12 4v16m-6-6 6 6 6-6',
 shield:'M12 2 4 5v6c0 5 3 8 8 11 5-3 8-6 8-11V5zM9 12l2 2 4-5',
 pc:'M3 4h18v12H3zM8 20h8m-4-4v4',
 chip:'M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3',
 speed:'M4 18a10 10 0 1 1 16 0M12 14l5-6m-6 7a1 1 0 1 0 2 0 1 1 0 1 0-2 0',
 pulse:'M3 18v3m6-9v9m6-14v14m6-18v18',
 check:'M4 12l5 5L20 6',next:'M9 5l7 7-7 7',dot:'M10 12a2 2 0 1 0 4 0 2 2 0 1 0-4 0'
};
function icon(n,w=19){return '<svg aria-hidden="true" viewBox="0 0 24 24" width="'+w+'" height="'+w+'" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"><path d="'+glyphs[n]+'"/></svg>'}
