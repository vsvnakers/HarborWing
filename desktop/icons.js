const glyphs={
 bolt:'M13.5 2 4 13h7l-.5 9L20 10.5h-7z',
 probeStop:'M4.5 4.5h15v15h-15z',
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
 check:'M4 12l5 5L20 6',next:'M9 5l7 7-7 7',dot:'M10 12a2 2 0 1 0 4 0 2 2 0 1 0-4 0',
 spark:'M12 2l2.2 6.6L21 11l-6.8 2.4L12 20l-2.2-6.6L3 11l6.8-2.4z',
 chat:'M21 11.5a8.5 8.5 0 0 1-12.5 7.5L3 20l1.4-4.7A8.5 8.5 0 1 1 21 11.5z',
 brain:'M12 3a4 4 0 0 0-4 4v1a3 3 0 0 0-2 5.2A3.5 3.5 0 0 0 9 19h6a3.5 3.5 0 0 0 3-5.8A3 3 0 0 0 16 8V7a4 4 0 0 0-4-4zm0 5v8',
 layers:'M12 3 3 8l9 5 9-5-9-5zM3 13l9 5 9-5M3 17l9 5 9-5',
 apps:'M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM17 14v6M14 17h6',
 palette:'M12 2a10 10 0 1 0 0 20h1.5a2.5 2.5 0 0 0 0-5H13a2 2 0 0 1 0-4h4a5 5 0 0 0 0-10zM7.5 10.5h.01M10.5 7.5h.01M14.5 7.5h.01',
 grid:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
 compact:'M4 6h16M4 12h16M4 18h16',
 edit:'M12 20h9M16.5 3.5a2.1 2.1 0 1 1 3 3L7 19l-4 1 1-4z',
 trash:'M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14',
 chevron:'M6 9l6 6 6-6',
 globe:'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zM2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z',
 star:'M12 2.5l2.9 5.9 6.5.9-4.7 4.6 1.1 6.5L12 17.3 6.2 20.4l1.1-6.5-4.7-4.6 6.5-.9z',
 refresh:'M21 12a9 9 0 1 1-2.6-6.4L21 8m0-5v5h-5',
 clinic:'M12 2a10 10 0 1 0 10 10M12 6v6l4 2M19 2v6m-3-3h6',
 key:'M7.5 15.5a4.5 4.5 0 1 1 4-6.5L21 9v3h-3v3h-3v-3h-3.5a4.5 4.5 0 0 1-4 3.5z',
 clock:'M12 2a10 10 0 1 0 10 10A10 10 0 0 0 12 2zm0 5v5l3.5 2',
 code:'M8 8l-4 4 4 4M16 8l4 4-4 4M14 4l-4 16',
 sidebar:'M4 4h16a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zm5 0v16'
};
function icon(n,w=19){return '<svg aria-hidden="true" viewBox="0 0 24 24" width="'+w+'" height="'+w+'" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"><path d="'+glyphs[n]+'"/></svg>'}
function signalBars(d,cls){
 const lvl=d>0?(d<=150?3:d<=300?2:1):0;
 return '<svg class="sig-svg '+cls+'" aria-hidden="true" viewBox="0 0 14 12" width="14" height="12">'
  +'<rect x="1" y="8" width="2.6" height="4" rx="1" class="'+(lvl>=1?'lit':'')+'"/>'
  +'<rect x="5.7" y="4.5" width="2.6" height="7.5" rx="1" class="'+(lvl>=2?'lit':'')+'"/>'
  +'<rect x="10.4" y="1" width="2.6" height="11" rx="1" class="'+(lvl>=3?'lit':'')+'"/>'
  +'</svg>';
}
