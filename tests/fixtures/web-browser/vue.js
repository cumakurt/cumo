// SPDX-License-Identifier: AGPL-3.0-only
import {createApp,h,ref,onMounted} from 'vue';
import {explore,features} from './common.js';
createApp({setup(){const stage=ref(0);onMounted(features);return ()=>h('section',[h('h1','Vue fixture '+stage.value),h('button',{type:'button',onClick:()=>{stage.value=1;explore();}},'Navigate')]);}}).mount('#root');
